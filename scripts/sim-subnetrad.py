#!/usr/bin/env python3
"""sim-subnetrad: lightweight Subnetra data-plane simulator for local development.

Two modes, mirroring the real subnetrad control surface used by subgrid-server:

  sim-subnetrad.py --check <config.json>
      Validate a candidate Subnetra node config (JSON structure, role/mode,
      local_id, listen_port, peers, unique PSKs, RFC 1918 overlay addresses).
      Exit 0 when valid, 1 otherwise (errors on stderr).

  sim-subnetrad.py --uds <socket> --config <config.json>
      Serve v1 status datagrams on an owner-only socket. SIGHUP simulates
      the supervisor restart by re-reading the config and rebinding the socket.
Only the Python 3 standard library is used (works on macOS and Linux).
No secrets are ever printed.
"""

import argparse
import ipaddress
import json
import os
import signal
import socket
import sys
import threading
import time

RFC1918 = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]
VALID_ROLES = {"hub", "routed_hub", "spoke", "routed_spoke"}


def _parse_cidr(value):
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError:
        return None
    if net.version != 4:
        return None
    if not any(net.subnet_of(r) for r in RFC1918):
        return None
    return net


def validate_config(path):
    """Return a list of validation errors (empty when the config is valid)."""
    errors = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except FileNotFoundError:
        return ["config file not found: %s" % path]
    except (OSError, ValueError) as exc:
        return ["invalid JSON: %s" % exc]
    if not isinstance(cfg, dict):
        return ["top-level config must be a JSON object"]

    role = cfg.get("role", cfg.get("mode"))
    if not isinstance(role, str) or role not in VALID_ROLES:
        errors.append("'role' (or 'mode') must be one of %s" % sorted(VALID_ROLES))

    local_id = cfg.get("local_id")
    if not isinstance(local_id, int) or isinstance(local_id, bool) or not 1 <= local_id <= 65535:
        errors.append("'local_id' must be an integer in 1..=65535")

    port = cfg.get("listen_port")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        errors.append("'listen_port' must be an integer in 1..=65535")

    subnet = cfg.get("virtual_subnet")
    vnet = _parse_cidr(subnet) if isinstance(subnet, str) else None
    if vnet is None:
        errors.append("'virtual_subnet' must be a canonical RFC 1918 IPv4 CIDR")

    mtu = cfg.get("local_tun_mtu", 1436)
    if not isinstance(mtu, int) or isinstance(mtu, bool) or not 576 <= mtu <= 1500:
        errors.append("'local_tun_mtu' must be an integer in 576..=1500")

    peers = cfg.get("peers")
    if not isinstance(peers, list):
        errors.append("'peers' must be a JSON array")
        return errors

    seen_ids = set()
    seen_psks = set()
    for idx, peer in enumerate(peers):
        where = "peers[%d]" % idx
        if not isinstance(peer, dict):
            errors.append("%s must be an object" % where)
            continue
        pid = peer.get("id")
        if not isinstance(pid, int) or isinstance(pid, bool) or not 1 <= pid <= 65535:
            errors.append("%s.id must be an integer in 1..=65535" % where)
        elif pid in seen_ids:
            errors.append("%s.id %d is duplicated" % (where, pid))
        else:
            seen_ids.add(pid)
        if not isinstance(peer.get("name"), str) or not peer.get("name"):
            errors.append("%s.name must be a non-empty string" % where)
        allowed = peer.get("allowed_src")
        anet = _parse_cidr(allowed) if isinstance(allowed, str) else None
        if anet is None:
            errors.append("%s.allowed_src must be a canonical RFC 1918 IPv4 CIDR" % where)
        elif vnet is not None and not anet.subnet_of(vnet):
            errors.append("%s.allowed_src %s is outside virtual_subnet %s" % (where, allowed, subnet))
        for lan in peer.get("lan_sources") or []:
            if not isinstance(lan, str) or _parse_cidr(lan) is None:
                errors.append("%s.lan_sources contains invalid CIDR %r" % (where, lan))
        psk = peer.get("psk")
        if not isinstance(psk, str) or len(psk) != 64 or any(c not in "0123456789abcdefABCDEF" for c in psk):
            errors.append("%s.psk must be 64 hex characters" % where)
        elif psk.lower() in seen_psks:
            errors.append("%s.psk is duplicated (every link needs a unique PSK)" % where)
        else:
            seen_psks.add(psk.lower())
        endpoint = peer.get("endpoint")
        if endpoint is not None and (not isinstance(endpoint, str) or ":" not in endpoint):
            errors.append("%s.endpoint must be host:port" % where)
    return errors


class Simulator:
    def __init__(self, config_path, uds_path):
        self.config_path = config_path
        self.uds_path = uds_path
        self.lock = threading.Lock()
        self.live = {}
        self.started = time.time()
        self.tick = 0
        self.reload_count = 0
        self.peer_state = {}

    def load(self):
        if not os.path.exists(self.config_path):
            return {"role": "hub", "local_id": 1, "listen_port": 18020, "peers": []}
        errors = validate_config(self.config_path)
        if errors:
            raise ValueError("; ".join(errors))
        with open(self.config_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def status(self):
        with self.lock:
            self.tick += 1
            tick = self.tick
            cfg = self.live
            peers_out = []
            for peer in cfg.get("peers", []):
                pid = int(peer.get("id", 0))
                st = self.peer_state.setdefault(
                    pid,
                    {"rx": 0, "tx": 0, "one_way": 0, "replay": 0, "auth": 0},
                )
                # Cycle behaviour every 12 polls: healthy -> degraded -> one-way NAT -> healthy.
                phase = (tick // 12) % 3
                if pid == 2:
                    phase = 0  # reserved probe slot stays healthy
                if phase == 0:
                    st["rx"] += 40 + (pid * 3) % 17
                    st["tx"] += 38 + (pid * 5) % 13
                    age = 2 + tick % 5
                    online = True
                elif phase == 1:
                    st["rx"] += 6
                    st["tx"] += 20
                    st["replay"] += 1
                    age = 95 + tick % 20
                    online = True
                else:
                    # Hub keeps transmitting, peer never answers: classic one-way NAT loss.
                    st["tx"] += 25
                    st["one_way"] += 3
                    age = 200 + tick * 2
                    online = False
                endpoint = peer.get("endpoint") or ""
                peers_out.append(
                    {
                        "id": pid,
                        "name": peer.get("name", "peer-%d" % pid),
                        "endpoint": endpoint,
                        "endpoint_known": bool(endpoint),
                        "allowed_src": peer.get("allowed_src", ""),
                        "lan_sources": peer.get("lan_sources") or [],
                        "last_seen_wall_ns": int(time.time() * 1e9) - age * 1_000_000_000,
                        "last_seen_age_seconds": age,
                        "online": online,
                        "rx_packets": st["rx"],
                        "tx_packets": st["tx"],
                        "rx_bytes": st["rx"] * 512,
                        "tx_bytes": st["tx"] * 480,
                        "counters": {
                            "one_way_nat": st["one_way"],
                            "replay_drop": st["replay"],
                            "auth_or_invalid": st["auth"],
                        },
                    }
                )
            return {
                "schema_version": 1,
                "version": "sim-0.1.0",
                "mode": "raw_direct",
                "local_id": int(cfg.get("local_id", 1)),
                "listen_port": int(cfg.get("listen_port", 18020)),
                "tun": "snr0",
                "peers": peers_out,
                "counters": {
                    "auth_or_invalid": 0,
                    "spoof": 0,
                    "reload_count": self.reload_count,
                },
            }

    def serve(self):
        os.makedirs(os.path.dirname(self.uds_path) or ".", exist_ok=True)
        os.umask(0o177)
        stopping = False
        restarting = False

        def control(sig, _frame):
            nonlocal stopping, restarting
            if sig == signal.SIGHUP:
                restarting = True
            else:
                stopping = True

        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, control)
        while not stopping:
            restarting = False
            self.live = self.load()
            self.peer_state.clear()
            if os.path.exists(self.uds_path):
                os.unlink(self.uds_path)
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as srv:
                srv.bind(self.uds_path)
                os.chmod(self.uds_path, 0o600)
                srv.settimeout(0.1)
                while not stopping and not restarting:
                    try:
                        command, sender = srv.recvfrom(4097)
                        if sender and command.strip() == b"status --json":
                            srv.sendto(json.dumps(self.status()).encode(), sender)
                    except (socket.timeout, FileNotFoundError, ConnectionRefusedError):
                        continue
            os.unlink(self.uds_path)
            self.reload_count += 1


def main(argv):
    parser = argparse.ArgumentParser(description="Subnetra data-plane simulator for Subgrid development")
    parser.add_argument("--check", nargs="?", const=True, metavar="CONFIG", help="validate a candidate config.json and exit")
    parser.add_argument("--uds", metavar="PATH", help="serve the control UDS at PATH")
    parser.add_argument("--config", metavar="PATH", help="live config.json used by the UDS server")
    args = parser.parse_args(argv)
    if args.check:
        errors = validate_config(args.config if args.check is True else args.check)
        if errors:
            for err in errors:
                sys.stderr.write("sim-subnetrad --check: %s\n" % err)
            return 1
        sys.stdout.write("sim-subnetrad --check: ok\n")
        return 0
    if args.uds:
        if not args.config:
            parser.error("--uds requires --config")
        try:
            Simulator(args.config, args.uds).serve()
        except (OSError, ValueError) as exc:
            sys.stderr.write("sim-subnetrad: %s\n" % exc)
            return 1
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

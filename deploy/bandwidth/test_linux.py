"""Run in a disposable, offline Linux container only. Requires CAP_NET_ADMIN."""
import fcntl
import os
from pathlib import Path
import socket
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

import helper


def measure(tun):
    """Drive both directions above the caps using two local UDP flows."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(("10.9.0.1", 0))
        peer.setblocking(False)
        packets = []
        for port in (9001, 9002):
            words = [0x4500, 1000, 0, 0, 0x4011, 0, 0x0a09, 2, 0x0a09, 1]
            words[5] = 65535 - sum(words)
            packets.append(struct.pack("!14H", *words, port, peer.getsockname()[1], 980, 0) + bytes(972))
        down = up = 0
        start = time.monotonic()
        while time.monotonic() - start < 3:
            for i in range(4):
                os.write(tun, packets[i % 2])
                peer.sendto(bytes(972), ("10.9.0.2", 9001 + i % 2))
            for receive in (lambda: os.read(tun, 2048), lambda: peer.recv(2048)):
                try:
                    while True:
                        size = len(receive())
                        if size == 1000:
                            up += 1
                        if size == 972:
                            down += 1
                except BlockingIOError:
                    pass
            time.sleep(0.001)
        duration = time.monotonic() - start
        return tuple(round(n * 0.008 / duration, 3) for n in (down, up))


class TestLimits(unittest.TestCase):
    def test_lifecycle(self):
        # Refuse to run in an existing host network.
        self.assertEqual(os.listdir("/sys/class/net"), ["lo"])
        with tempfile.TemporaryDirectory() as tmp, open("/dev/net/tun", "r+b", buffering=0) as tun:
            fd = tun.fileno()
            fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", b"sample0", 0x1001))
            os.set_blocking(fd, False)
            helper.run("ip", "addr", "add", "10.9.0.1/24", "dev", "sample0")
            helper.run("ip", "link", "set", "dev", "sample0", "mtu", "1280", "up")
            mapping = [dict(application="demo", id="a", interface="sample0",
                            download_kbps=0, upload_kbps=0)]
            ctl = helper.Controller(mapping, Path(tmp))
            gw = ctl.gateways["demo", "a"]
            initial = gw.status()
            self.assertTrue(initial["applied"])
            self.assertFalse(ctl.handle(dict(action="list", application="other"))["services"])

            def change(d, u, rev=None):
                return ctl.handle(dict(action="set", application="demo", id="a",
                                       revision=rev or gw.load()["revision"],
                                       download_kbps=d, upload_kbps=u))

            for invalid in (-1, True, 63, 1_000_001, 80.1):
                with self.assertRaises(ValueError):
                    change(8000, invalid)
            self.assertEqual(gw.status(), initial)
            result = change(8000, 2000)["bandwidth"]
            self.assertTrue(result["applied"])
            self.assertEqual(change(0, 0, initial["revision"])["error"], "conflict")
            observed = measure(fd)
            print("Measured download/upload (Mbps)", observed)
            for actual, expected in zip(observed, (8, 2)):
                self.assertAlmostEqual(actual, expected, delta=expected * 0.12)
            with patch.object(helper, "store", side_effect=OSError):
                with self.assertRaises(OSError):
                    change(4000, 1000)
            self.assertEqual(gw.status(), result)
            helper.run("tc", "qdisc", "del", "dev", "sample0", "root")
            self.assertFalse(gw.status()["applied"])
            restarted = helper.Controller(mapping, Path(tmp))
            restarted.reconcile()
            self.assertEqual(gw.status(), result)
            for pair in [(0, 512), (128, 0), (0, 0)]:
                self.assertTrue(change(*pair)["bandwidth"]["applied"])
            self.assertEqual(set(os.listdir("/sys/class/net")), {"lo", "sample0"})
            helper.run("tc", "qdisc", "replace", "dev", "sample0", "root", "handle",
                       "f123:", "tbf", "rate", "3mbit", "burst", "9000", "latency", "50ms")
            with self.assertRaises(ValueError):
                change(4000, 1000)
            self.assertEqual(helper.queues("sample0")[0]["handle"], "f123:")
            self.assertFalse(gw.status()["applied"])
            helper.run("tc", "qdisc", "del", "dev", "sample0", "root")
            self.assertTrue(gw.status()["applied"])


if __name__ == "__main__":
    unittest.main()

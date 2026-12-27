#!/usr/bin/env python3
"""Only for the disposable Subgrid Linux acceptance environment."""
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time

config = Path(os.environ["SUBNETRA_CONFIG"])
sock = Path(os.environ["SUBNETRA_SOCK"])
pidfile = sock.with_suffix(".pid")
if pidfile.exists():
    pid = int(pidfile.read_text())
    # Wait for process exit, including when the container init reaps the
    # child immediately. A separate /proc existence check races the reaper.
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        pass
    else:
        try:
            if os.readlink(f"/proc/{pid}/exe") != os.path.realpath(os.environ["SUBGRID_REAL_SUBNETRAD"]):
                raise SystemExit("unexpected process for test PID")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 3)[0]:
                raise SystemExit("previous daemon still present")
        except (FileNotFoundError, ProcessLookupError):
            pass
        finally:
            os.close(fd)
    pidfile.unlink()
    sock.unlink(missing_ok=True)
def baseline(action):
    if os.environ.get("SUBGRID_SECURITY_DIR"):
        subprocess.run([Path(os.environ["SUBGRID_SECURITY_DIR"])/"subgrid-hub-policy", action,
                        "--config",config,"--socket",sock,"--baseline",config.with_suffix(".drops")],
                       check=True,timeout=6)


if sys.argv[1] == "restart":
    baseline("close")
    daemon = subprocess.Popen([os.environ["SUBGRID_REAL_SUBNETRAD"], "--config", config],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, start_new_session=True)
    pidfile.write_text(str(daemon.pid))
    for _ in range(200):
        if daemon.poll() is not None:
            raise SystemExit("daemon failed to start")
        if sock.exists():
            break
        time.sleep(0.01)
    else:
        raise SystemExit("socket not ready")
    baseline("activate")
    fail = sock.with_suffix(".fail")
    if fail.exists():
        fail.unlink()
        raise SystemExit("synthetic post-start failure")
elif sys.argv[1] != "stop":
    raise SystemExit("invalid supervisor action")

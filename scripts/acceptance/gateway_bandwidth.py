"""Browser acceptance for shared gateway limits on loopback with synthetic services.

Run cargo build --locked --bin subgrid-server first. Use Python Playwright with
Chromium, or set SUBGRID_CHROME_CHANNEL=chrome for an installed Google Chrome.
"""
import json
import os
import socket
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from secrets import token_bytes, token_urlsafe
from socketserver import StreamRequestHandler, UnixStreamServer
from threading import Thread
from time import sleep
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright


def inventory(request):
    assert request["application"] == "orchard" and request["change"]["action"] == "list"
    return dict(ok=True, application="orchard", inventory=dict(
        revision="provider-1", devices=[], services=[
            dict(id="a", label="north", ready=True, lab=3, alias="Annex"),
            dict(id="b", label="south", ready=True, lab=1, alias=""),
        ]))


class Limits:
    """The helper and enrollment provider have independent revisions."""

    def __init__(self):
        self.available = self.applied = True
        self.rates = (0, 0)
        self.version = 1

    def state(self):
        return dict(download_kbps=self.rates[0], upload_kbps=self.rates[1],
                    revision=f"limits-{self.version}", applied=self.applied)

    def handle(self, request):
        if not self.available or request["application"] != "orchard":
            return dict(ok=False, error="unavailable")
        if request["action"] == "list":
            return dict(ok=True, application="orchard", services={"a": self.state()})
        if (request["action"] != "set" or request["id"] != "a"
                or request["revision"] != self.state()["revision"]):
            return dict(ok=False, error="conflict")
        self.rates = request["download_kbps"], request["upload_kbps"]
        self.applied = True
        self.version += 1
        return dict(ok=True, application="orchard", id="a", bandwidth=self.state())


@contextmanager
def service(path, respond):
    class Handler(StreamRequestHandler):
        def handle(self):
            response = respond(json.loads(self.rfile.readline(131072)))
            self.wfile.write((json.dumps(response) + "\n").encode())

    with UnixStreamServer(str(path), Handler) as server:
        path.chmod(0o600)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def console(folder, limits):
    binary = Path(__file__).resolve().parents[2] / "target/debug/subgrid-server"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    for name in ("master", "signing"):
        (folder / name).write_bytes(token_bytes(32))
        (folder / name).chmod(0o400)
    config = folder / "console.toml"
    config.write_text(f"""
[server]
console_bind = "127.0.0.1:{port}"
database = "{folder}/data.db"
master_key_file = "{folder}/master"
signing_key_file = "{folder}/signing"
diagnostics_poll_interval_secs = 0
bandwidth_socket = "{folder}/limits.sock"
[server.applications]
orchard = "{folder}/orchard.sock"
[ipam]
supernet = "10.70.0.0/16"
default_hub_subnet = "10.70.0.0/24"
reserve_probe_slot = true
[default_hub]
id = "hub-default"
display_name = "Demo Hub"
endpoint = "127.0.0.1:18020"
listen_port = 18020
uds_socket = "{folder}/hub.sock"
config_path = "{folder}/hub.json"
""")
    cmd = [binary, "--config", config]
    password = token_urlsafe(24)
    subprocess.run(cmd + ["--bootstrap-admin", "--username", "admin", "--display-name", "Admin"],
                   env={**os.environ, "SUBGRID_BOOTSTRAP_PASSWORD": password}, check=True,
                   stdout=subprocess.DEVNULL)
    base = f"http://localhost:{port}"
    with service(folder / "orchard.sock", inventory), service(folder / "limits.sock", limits.handle):
        server = subprocess.Popen(cmd, stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    break
                try:
                    with urlopen(base + "/healthz", timeout=1):
                        break
                except OSError:
                    sleep(.05)
            else:
                raise RuntimeError("Console did not become ready")
            assert server.poll() is None
            yield base, password
        finally:
            server.terminate()
            server.wait(timeout=5)


def exercise(page, base, password, limits):
    assert page.request.post(base + "/api/v1/auth/login",
                             data=dict(username="admin", password=password)).ok
    nodes = page.locator("[data-nodes]")
    panel = page.locator("[data-gateway-bandwidth]")
    editor = panel.locator("[data-bandwidth-editor]")
    state = panel.locator("[data-bandwidth-state]")
    summary = panel.locator("[data-bandwidth-summary]")
    down = editor.locator("[name=download_mbps]")
    up = editor.locator("[name=upload_mbps]")
    review = panel.locator("[data-bandwidth-review]")

    def open_limits(lang="zh-CN"):
        page.goto(f"{base}/console/applications?lang={lang}")
        expect(nodes.locator("tr")).to_have_count(2)
        name = "服务节点" if lang == "zh-CN" else "Service nodes"
        page.get_by_role("button", name=name, exact=True).click()
        expect(nodes.locator("[data-bandwidth-open]")).to_have_count(1)
        nodes.locator("tr").filter(has_text="north").locator("[data-bandwidth-open]").click()
        expect(editor).to_be_visible()

    def save(status=200):
        def confirm(dialog):
            if status == 409:
                # A second administrator has changed the rate revision during review.
                limits.version += 1
            dialog.accept()

        page.once("dialog", confirm)
        with page.expect_response(lambda r: r.url.endswith("/api/v1/reviews/confirm")) as response:
            review.click()
        assert response.value.status == status

    open_limits()
    expect(down).to_have_value("0")
    expect(review).to_be_disabled()
    for invalid in ("", "-1", "0.063", "0.1234", "1e2", "1000.001"):
        down.fill(invalid)
        expect(review).to_be_disabled()
    down.fill("8")
    up.fill("2")
    page.once("dialog", lambda dialog: dialog.dismiss())
    with page.expect_event("dialog") as prompt:
        review.click()
    for text in ("三号实验室", "Annex", "8 Mbps", "2 Mbps"):
        assert text in prompt.value.message
    assert limits.rates == (0, 0)
    expect(down).to_have_value("8")
    save()
    assert limits.rates == (8000, 2000)
    expect(summary).to_contain_text("8 Mbps")
    expect(state).to_contain_text("已生效")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    open_limits()
    expect(down).to_have_value("8")
    expect(up).to_have_value("2")
    down.fill("0")
    up.fill("0.512")
    save(409)
    assert limits.rates == (8000, 2000)
    expect(up).to_have_value("0.512")
    panel.locator("[data-bandwidth-reset]").click()
    expect(down).to_have_value("8")
    down.fill("0")
    up.fill("0.512")
    save()
    assert limits.rates == (0, 512)
    open_limits("en")
    expect(summary).to_contain_text("Unlimited")
    expect(summary).to_contain_text("0.512 Mbps")
    limits.available = False
    expect(editor).to_be_hidden(timeout=7000)
    expect(nodes).to_contain_text("north")
    limits.applied = False
    limits.available = True
    expect(state).to_contain_text("Not applied", timeout=7000)
    save()
    expect(state).to_contain_text("Applied")
    assert limits.rates == (0, 512) and limits.applied
    panel.locator("[data-bandwidth-clear]").click()
    expect(up).to_have_value("0")
    save()
    assert limits.rates == (0, 0)
    open_limits()
    expect(up).to_have_value("0")
    expect(review).to_be_disabled()


if __name__ == "__main__":
    with sync_playwright() as pw, tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        browser = pw.chromium.launch(channel=os.environ.get("SUBGRID_CHROME_CHANNEL") or None)
        helper = Limits()
        with console(Path(tmp), helper) as (url, secret):
            for width, height, scheme in [(1440, 900, "dark"), (390, 844, "light")]:
                page = browser.new_page(viewport=dict(width=width, height=height),
                                        color_scheme=scheme, has_touch=width < 600)
                page.set_default_timeout(7500)
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                exercise(page, url, secret, helper)
                assert not errors, errors
                page.close()
                print(f"Gateway bandwidth passed at {width} × {height}")
        browser.close()

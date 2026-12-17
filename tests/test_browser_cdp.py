"""End-to-end headless Chrome CDP test: real mouse events, real file downloads, and local /docs."""

from __future__ import annotations

import base64
import dataclasses
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path

import pytest
import uvicorn

from devguard import runner
from devguard.app import create_app
from devguard.config import load_settings

ROOT = Path(__file__).resolve().parent.parent
SECRETS = (Path(__file__).resolve().parent / "fixture_secrets.txt").read_text().split()


def find_chrome() -> str | None:
    mac_chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    if mac_chrome.is_file():
        return str(mac_chrome)
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CDPClient:
    """Minimal stdlib WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str):
        rest = ws_url.removeprefix("ws://")
        host_port, path = rest.split("/", 1)
        host, port_s = host_port.split(":")
        self.sock = socket.create_connection((host, int(port_s)), timeout=15)
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET /{path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP handshake EOF")
            buf += chunk
        header, self._buf = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in header.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"CDP handshake failed: {header!r}")
        self._next_id = 0
        self.events: list[dict] = []

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("CDP socket closed")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _recv_frame(self) -> str:
        b1, b2 = self._recv_exact(2)
        opcode = b1 & 0x0F
        length = b2 & 0x7F
        if length == 126:
            length = struct.unpack("!H", self._recv_exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self._recv_exact(8))[0]
        if b2 & 0x80:
            mask = self._recv_exact(4)
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(self._recv_exact(length)))
        else:
            payload = self._recv_exact(length)
        if opcode == 0x8:
            raise RuntimeError("CDP websocket closed")
        return payload.decode("utf-8", errors="replace")

    def _send_frame(self, text: str) -> None:
        data = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        n = len(data)
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        self.sock.sendall(header + masked)

    def call(self, method: str, **params) -> dict:
        self._next_id += 1
        cid = self._next_id
        self._send_frame(json.dumps({"id": cid, "method": method, "params": params}))
        while True:
            msg = json.loads(self._recv_frame())
            if msg.get("id") == cid:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)

    def eval(self, expr: str):
        res = self.call("Runtime.evaluate", expression=expr, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception in {expr}: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def wait_for(self, js_predicate: str, timeout: float = 15.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            val = self.eval(js_predicate)
            if val:
                return val
            time.sleep(0.05)
        raise AssertionError(f"Timed out waiting for: {js_predicate}")

    def real_click(self, selector: str, text_contains: str | None = None) -> dict:
        js = f"""(() => {{
            const nodes = Array.from(document.querySelectorAll({json.dumps(selector)}));
            const needle = {json.dumps(text_contains)};
            const el = needle ? nodes.find(n => n.textContent.includes(needle)) : nodes[0];
            if (!el) return null;
            el.scrollIntoView({{block: 'center', inline: 'center'}});
            const r = el.getBoundingClientRect();
            const x = Math.round(r.left + r.width / 2);
            const y = Math.round(r.top + r.height / 2);
            const hit = document.elementFromPoint(x, y);
            const ok = hit === el || el.contains(hit) || (hit && hit.contains(el));
            return {{x, y, ok, tag: el.tagName, hitTag: hit ? hit.tagName : null}};
        }})()"""
        info = self.eval(js)
        assert info is not None, f"Element not found: {selector} ({text_contains})"
        assert info["ok"], f"Element covered at ({info['x']}, {info['y']}): {info}"
        x, y = info["x"], info["y"]
        self.call("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)
        self.call("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)
        self.call("Input.dispatchMouseEvent", type="mouseReleased", x=x, y=y, button="left", clickCount=1)
        return info

    def real_key(self, key: str, code: str, vk: int) -> None:
        self.call("Input.dispatchKeyEvent", type="rawKeyDown", key=key, code=code,
                  windowsVirtualKeyCode=vk, nativeVirtualKeyCode=vk)
        self.call("Input.dispatchKeyEvent", type="keyUp", key=key, code=code,
                  windowsVirtualKeyCode=vk, nativeVirtualKeyCode=vk)

    def real_type(self, selector: str, text: str) -> None:
        self.real_click(selector)
        self.eval(f"""(() => {{
            const el = document.querySelector({json.dumps(selector)});
            el.value = '';
            el.dispatchEvent(new Event('input', {{ bubbles: true }}));
        }})()""")
        if text:
            self.call("Input.insertText", text=text)


@pytest.mark.integration
def test_browser_real_mouse_downloads_and_docs():
    chrome_bin = find_chrome()
    if not chrome_bin or not (runner.find_binary("trivy") and runner.find_binary("gitleaks")):
        pytest.skip("Chrome, Trivy, and Gitleaks are required")

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        download_dir = tmp_path / "downloads"
        download_dir.mkdir()
        port = free_port()
        cdp_port = free_port()

        base_settings = load_settings(ROOT / "devguard.toml")
        settings = dataclasses.replace(base_settings, port=port, database=tmp_path / "e2e.db")
        app = create_app(settings)

        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.05)

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/evaluation/run",
            data=b"{}",
            headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            eval_id = json.loads(resp.read())["id"]
        for _ in range(300):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/evaluation/runs/{eval_id}") as resp:
                ev = json.loads(resp.read())
                if ev["status"] != "running":
                    assert ev["status"] == "passed", ev
                    break
            time.sleep(0.1)

        chrome = subprocess.Popen(
            [
                chrome_bin,
                "--headless=new",
                "--disable-gpu",
                "--no-first-run",
                "--no-default-browser-check",
                f"--user-data-dir={tmp_path / 'chrome-profile'}",
                f"--remote-debugging-port={cdp_port}",
                "--window-size=1440,900",
                f"http://127.0.0.1:{port}/",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            targets = None
            for _ in range(100):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1) as resp:
                        targets = [t for t in json.loads(resp.read()) if t.get("type") == "page"]
                        if targets:
                            break
                except Exception:
                    time.sleep(0.05)
            assert targets, "No Chrome page target found"

            cdp = CDPClient(targets[0]["webSocketDebuggerUrl"])
            cdp.call("Page.enable")
            cdp.call("Runtime.enable")
            cdp.call("Network.enable")
            cdp.call("Log.enable")
            cdp.call("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(download_dir))

            # 1. Projects & New scan form via real mouse clicks
            cdp.wait_for("document.querySelector('h1')?.textContent === 'Projects'")
            assert cdp.eval("document.title") == "Projects — DevGuard"
            cdp.real_click('nav a[data-nav="new"]')
            cdp.wait_for("document.querySelector('h1')?.textContent === 'New scan'")

            # Unchecked #confirm blocks form submission on real click
            cdp.real_type("#target", "/etc")
            cdp.real_click('button[type="submit"]', "Scan")
            time.sleep(0.1)
            assert cdp.eval("location.hash") == "#/scans/new"
            assert cdp.eval("!document.querySelector('#confirm').checkValidity()")

            # Check #confirm with real mouse click and test a refused folder
            cdp.real_click("#confirm")
            assert cdp.eval("document.querySelector('#confirm').checked") is True
            cdp.real_click('button[type="submit"]', "Scan")
            cdp.wait_for("document.querySelector('.banner.error')?.textContent?.includes('too broad')")

            # 2. Navigate to Scan #1 and verify real file downloads to disk (JSON, Markdown, HTML)
            cdp.real_click('nav a[data-nav="history"]')
            cdp.wait_for("document.querySelector('h1')?.textContent === 'History'")
            cdp.real_click('a[href="#/scans/1"]')
            cdp.wait_for("document.querySelector('.scan-meta')?.textContent?.startsWith('Scan #1 ')")
            cdp.real_click('button[role="tab"]', "All findings")
            cdp.wait_for("document.querySelectorAll('tbody tr').length >= 49")

            for ext, label in (("json", "JSON"), ("md", "Markdown"), ("html", "HTML")):
                cdp.real_click(".menu summary", "More")
                cdp.real_click(f'a[href="/api/scans/1/export?format={ext}"]', label)
                target_file = download_dir / f"devguard-scan-1.{ext}"
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if target_file.exists() and target_file.stat().st_size > 0 and not list(download_dir.glob("*.crdownload")):
                        break
                    time.sleep(0.05)
                assert target_file.exists() and target_file.stat().st_size > 100
                raw = target_file.read_text()
                assert all(sec not in raw for sec in SECRETS)
                assert "DevGuard reports scanner observations, not proof that an application is secure." in raw

            # 3. Finding drawer, background inert, real Escape key, and auto-close on route change
            cdp.real_click('button[role="tab"]', "Passwords and keys")
            cdp.wait_for("location.hash.includes('category=secret')")
            cdp.wait_for("document.querySelectorAll('section[aria-label=\"Findings\"] tbody tr').length === 4")

            cdp.real_click("section[aria-label=\"Findings\"] tbody button.linklike")
            cdp.wait_for("Boolean(document.querySelector('.drawer h2'))")
            assert cdp.eval("document.querySelector('main').inert === true")
            assert "Value redacted" in cdp.eval("document.querySelector('.drawer .banner.info')?.textContent")

            cdp.real_type("#triage-note", "real mouse triage test")
            cdp.real_click(".drawer .statuses button", "False alarm")
            cdp.wait_for("document.querySelector('#toast').textContent === 'Marked as “False alarm”.Undo'")

            cdp.real_key("Escape", "Escape", 27)
            cdp.wait_for("!document.querySelector('.drawer')")
            assert cdp.eval("document.querySelector('main').inert === false")
            cdp.wait_for("document.querySelectorAll('section[aria-label=\"Findings\"] tbody tr').length === 3")

            cdp.real_click("label", "Show false alarms")
            cdp.wait_for("document.querySelectorAll('section[aria-label=\"Findings\"] tbody tr.fp').length === 1")
            cdp.real_click("section[aria-label=\"Findings\"] tbody tr.fp button.linklike")
            cdp.wait_for("Boolean(document.querySelector('.drawer h2'))")
            assert cdp.eval("document.querySelector('#triage-note').value") == "real mouse triage test"
            cdp.real_type("#triage-note", "")
            cdp.real_click(".drawer .statuses button", "Open")
            cdp.wait_for("document.querySelector('#toast').textContent === 'Marked as “Open”.Undo'")
            cdp.real_click(".drawer summary", "Technical details")
            cdp.real_click('.drawer a[href="#/scans/2"]')
            cdp.wait_for("document.querySelector('.scan-meta')?.textContent?.startsWith('Scan #2 ')")
            assert not cdp.eval("Boolean(document.querySelector('.drawer'))")
            assert cdp.eval("document.querySelector('main').inert === false")

            # 4. History selection & Compare tabs via real mouse clicks
            cdp.real_click('nav a[data-nav="history"]')
            cdp.wait_for("document.querySelector('h1')?.textContent === 'History'")
            cdp.real_click('tbody tr:nth-child(1) input[type="checkbox"]')
            cdp.real_click('tbody tr:nth-child(2) input[type="checkbox"]')
            cdp.wait_for("!document.querySelector('.page-head button.btn').disabled")
            cdp.real_click(".page-head button.btn", "Compare selected (2/2)")
            cdp.wait_for("document.querySelector('h1')?.textContent === 'Compare scans'")
            cdp.wait_for("Boolean(document.querySelector('button[role=\"tab\"]'))")
            cdp.real_click('button[role="tab"]', "Resolved")
            cdp.wait_for("document.querySelectorAll('tbody tr').length >= 49")

            # 5. Evaluation page & real download of Markdown evidence
            cdp.real_click('nav a[data-nav="evaluation"]')
            cdp.wait_for("document.querySelector('h1')?.textContent === 'Evaluation'")
            cdp.wait_for("document.querySelectorAll('.pass').length === 4")
            cdp.real_click('a[href="/api/evaluation/runs/1/export"]', "Export evidence (Markdown)")
            eval_md = download_dir / "devguard-evaluation-1.md"
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if eval_md.exists() and eval_md.stat().st_size > 0 and not list(download_dir.glob("*.crdownload")):
                    break
                time.sleep(0.05)
            assert eval_md.exists() and eval_md.stat().st_size > 100
            assert all(sec not in eval_md.read_text() for sec in SECRETS)

            # 6. Locally vendored /docs page renders every API operation without external CDN
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/openapi.json") as resp:
                operations = sum(len(methods) for methods in json.loads(resp.read())["paths"].values())
            cdp.call("Page.navigate", url=f"http://127.0.0.1:{port}/docs")
            cdp.wait_for(f"document.querySelectorAll('.opblock').length === {operations}")

            # 7. Downloaded self-contained HTML report opens cleanly via file://
            html_file = download_dir / "devguard-scan-1.html"
            cdp.call("Page.navigate", url=html_file.as_uri())
            cdp.wait_for("document.querySelector('h1')?.textContent?.includes('DevGuard scan report #1')")
            assert cdp.eval("document.querySelectorAll('table').length >= 4")

            # 8. Zero external network requests and zero console/CSP errors
            bad_urls = []
            console_errors = []
            for ev in cdp.events:
                method = ev.get("method")
                if method == "Network.requestWillBeSent":
                    url = ev["params"]["request"]["url"]
                    if not (url.startswith(f"http://127.0.0.1:{port}/") or url.startswith("data:") or url.startswith("file://")):
                        bad_urls.append(url)
                elif method in ("Runtime.exceptionThrown", "Security.securityStateChanged"):
                    console_errors.append(ev)
                elif method == "Log.entryAdded" and ev["params"]["entry"].get("level") == "error":
                    entry = ev["params"]["entry"]
                    if entry.get("source") == "network" and entry.get("url", "").endswith("/api/projects") and "400" in entry.get("text", ""):
                        continue
                    console_errors.append(entry)
            assert not bad_urls, f"External requests detected: {bad_urls}"
            assert not console_errors, f"Console/CSP errors detected: {console_errors}"
        finally:
            chrome.kill()
            chrome.wait()
            server.should_exit = True
            thread.join(timeout=5)


NARROW_ROUTES = ("/", "/scans/new", "/history", "/history?target=/home/someone/projects/a-deliberately-long-directory-name"
                 "/services/payments-api/vulnerable-app", "/compare", "/evaluation", "/scans/1", "/scans/1?view=all", "/scans/1?view=details", "/scans/2")


@pytest.mark.integration
@pytest.mark.parametrize("width", [375, 320])
def test_browser_no_horizontal_overflow_on_narrow_screens(width):
    """Audit finding F-08: no page may scroll sideways on a phone-sized viewport.

    Needs only Chrome. The database is seeded directly, with a long target path, because the
    original overflow came from the target <select> growing to the width of that path.
    """
    chrome_bin = find_chrome()
    if not chrome_bin:
        pytest.skip("Chrome is required")
    from devguard import db

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        port, cdp_port = free_port(), free_port()
        settings = dataclasses.replace(load_settings(ROOT / "devguard.toml"), port=port, database=tmp_path / "narrow.db")
        app = create_app(settings)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1):
                    break
            except Exception:
                time.sleep(0.05)

        target = "/home/someone/projects/a-deliberately-long-directory-name/services/payments-api/vulnerable-app"
        conn = db.connect(settings.database)
        try:
            for label in ("first scan with a fairly long label", None):
                sid = db.create_scan(conn, target, label)
                db.insert_findings(conn, [dict(
                    scan_id=sid, scanner="trivy-config", category="config", rule_or_vulnerability_id="DS-0002",
                    title="Image user should not be 'root' — a long title that has to wrap on a phone",
                    severity="high", original_severity="HIGH", affected_target="deploy/docker/Dockerfile.production",
                    file_path="deploy/docker/Dockerfile.production", description="d", remediation="r",
                    fingerprint="a" * 64, first_seen=db.utcnow(), occurrences=1)])
                for scanner in ("trivy-dependency", "gitleaks", "trivy-config"):
                    db.update_scanner_run(conn, sid, scanner, status="success",
                                          findings_count=1 if scanner == "trivy-config" else 0)
                db.update_scan(conn, sid, status="completed", started_at=db.utcnow(), finished_at=db.utcnow(),
                               elapsed_ms=1200, risk_score=5)
        finally:
            conn.close()

        chrome = subprocess.Popen(
            [chrome_bin, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
             f"--user-data-dir={tmp_path / 'chrome-profile'}", f"--remote-debugging-port={cdp_port}", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            targets = None
            for _ in range(100):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1) as resp:
                        targets = [t for t in json.loads(resp.read()) if t.get("type") == "page"]
                        if targets:
                            break
                except Exception:
                    time.sleep(0.05)
            assert targets, "No Chrome page target found"
            cdp = CDPClient(targets[0]["webSocketDebuggerUrl"])
            cdp.call("Page.enable")
            cdp.call("Runtime.enable")
            cdp.call("Emulation.setDeviceMetricsOverride", width=width, height=800, deviceScaleFactor=2, mobile=True)

            overflowing = {}
            for route in NARROW_ROUTES:
                cdp.call("Page.navigate", url="about:blank")
                cdp.call("Page.navigate", url=f"http://127.0.0.1:{port}/#{route}")
                cdp.wait_for("!!document.querySelector('#app h1')")
                time.sleep(0.4)      # let the lists and charts that load after the heading render
                assert cdp.eval("document.documentElement.clientWidth") == width
                scroll_width = cdp.eval("document.documentElement.scrollWidth")
                if scroll_width > width:
                    overflowing[route] = scroll_width
            assert not overflowing, f"pages wider than the {width}px viewport: {overflowing}"
        finally:
            chrome.kill()
            chrome.wait()
            server.should_exit = True
            thread.join(timeout=5)


@pytest.mark.integration
def test_browser_incomplete_scans_never_read_as_clean_or_improved():
    """A failed or partial scan must not show a risk of 0, plot as a drop to zero, or count as an improvement."""
    chrome_bin = find_chrome()
    if not chrome_bin:
        pytest.skip("Chrome is required")
    from devguard import db

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        port, cdp_port = free_port(), free_port()
        settings = dataclasses.replace(load_settings(ROOT / "devguard.toml"), port=port, database=tmp_path / "risk.db")
        server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="warning"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1):
                    break
            except Exception:
                time.sleep(0.05)

        # Scan 1 and 2 are complete (20, then 5); scan 3 is partial (5); scan 4, the latest, failed (0).
        seeded = [("completed", 20, ()), ("completed", 5, ()), ("partial", 5, ("gitleaks",)),
                  ("failed", 0, ("trivy-dependency", "gitleaks", "trivy-config"))]
        conn = db.connect(settings.database)
        try:
            for status, score, missing in seeded:
                sid = db.create_scan(conn, "/srv/app", None)
                for scanner in ("trivy-dependency", "gitleaks", "trivy-config"):
                    if scanner in missing:
                        db.update_scanner_run(conn, sid, scanner, status="not_installed", error_message="not found on PATH")
                    else:
                        db.update_scanner_run(conn, sid, scanner, status="success", findings_count=0)
                db.update_scan(conn, sid, status=status, started_at=db.utcnow(), finished_at=db.utcnow(),
                               elapsed_ms=100, risk_score=score)
        finally:
            conn.close()

        chrome = subprocess.Popen(
            [chrome_bin, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
             f"--user-data-dir={tmp_path / 'chrome-profile'}", f"--remote-debugging-port={cdp_port}",
             "--window-size=1280,900", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            targets = None
            for _ in range(100):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1) as resp:
                        targets = [t for t in json.loads(resp.read()) if t.get("type") == "page"]
                        if targets:
                            break
                except Exception:
                    time.sleep(0.05)
            assert targets, "No Chrome page target found"
            cdp = CDPClient(targets[0]["webSocketDebuggerUrl"])
            cdp.call("Page.enable")
            cdp.call("Runtime.enable")
            base = f"http://127.0.0.1:{port}"
            risk_card = ("[...document.querySelectorAll('.card')].find(c => "
                         "c.querySelector('.stat-label')?.textContent === 'Risk score')")

            def open_route(route):
                cdp.call("Page.navigate", url="about:blank")
                cdp.call("Page.navigate", url=f"{base}/#{route}")
                cdp.wait_for(f"!!({risk_card})")

            # Projects: the latest scan failed, so the result is unknown.
            cdp.call("Page.navigate", url=f"{base}/#/")
            cdp.wait_for("(document.getElementById('app')?.textContent ?? '').includes('Scan failed, result unknown')")
            assert not cdp.eval("document.getElementById('app').textContent.includes('No known problems')")
            assert cdp.eval("document.getElementById('app').textContent.includes('Passwords and keys were not checked: Gitleaks was not installed')")

            # The failed scan has no score — not "0".
            open_route("/scans/4?view=details")
            assert cdp.eval(f"({risk_card}).querySelector('.stat').textContent") == "—"
            card_text = cdp.eval(f"({risk_card}).textContent")
            assert "Level: Unknown" in card_text and "Incomplete — 3 scanner(s) did not run" in card_text
            assert "No score available" in card_text

            # History of one target: the failed scan is not plotted; the partial one is hollow.
            cdp.call("Page.navigate", url="about:blank")
            cdp.call("Page.navigate", url=f"{base}/#/history?target=/srv/app")
            cdp.wait_for("document.querySelectorAll('svg.chart circle').length > 0")
            rows = cdp.eval("[...document.querySelectorAll('tbody tr')].filter(r => r.textContent.includes('#'))"
                            ".map(r => [r.cells[1].textContent, r.cells[r.cells.length - 1].textContent])")
            assert ["#4", "—"] in rows and ["#3", "5"] in rows and ["#1", "20"] in rows
            assert cdp.eval("document.querySelectorAll('svg.chart circle').length") == 3
            assert cdp.eval("document.querySelectorAll('svg.chart circle.hollow').length") == 1
            assert cdp.eval("document.getElementById('app').textContent.includes("
                            "'1 incomplete scan(s) without a usable score are not plotted.')")

            # Compare without parameters: defaults to the two latest *completed* scans (1 and 2), not the partial one.
            open_route("/compare")
            assert cdp.eval("[document.getElementById('base').value, document.getElementById('head').value]") == ["1", "2"]
            assert cdp.eval(f"({risk_card}).querySelector('.delta-na')") is None

            # Compare, both complete: the ordinary delta is still shown.
            open_route("/compare?base=1&head=2")
            assert cdp.eval(f"({risk_card}).querySelector('.delta-down')?.textContent") == "-15 (lower)"
            assert cdp.eval(f"({risk_card}).querySelector('.delta-na')") is None

            # Compare, head partial: a lower score is not an improvement.
            open_route("/compare?base=1&head=3")
            assert cdp.eval(f"({risk_card}).querySelector('.delta-down')") is None
            note = cdp.eval(f"({risk_card}).querySelector('.delta-na').textContent")
            assert note == "Not directly comparable — scan #3 is incomplete (partial)."
            assert cdp.eval(f"({risk_card}).querySelector('.stat').textContent") == "20 → 5"

            # Compare, head failed: the API refuses the comparison, so no risk figures are shown at all.
            cdp.call("Page.navigate", url="about:blank")
            cdp.call("Page.navigate", url=f"{base}/#/compare?base=1&head=4")
            cdp.wait_for("document.getElementById('app')?.textContent?.includes('only completed or partial scans can be compared')")
            assert cdp.eval(f"!({risk_card})")
        finally:
            chrome.kill()
            chrome.wait()
            server.should_exit = True
            thread.join(timeout=5)


# ------------------------------------------------------------------ redesign (stage A1)

@contextmanager
def open_app(seed, width=1280, height=900, mobile=False, **overrides):
    """A DevGuard server on a seeded temporary database and a headless Chrome page: yields (cdp, base URL)."""
    chrome_bin = find_chrome()
    if not chrome_bin:
        pytest.skip("Chrome is required")
    from devguard import db

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        tmp_path = Path(tmp)
        port, cdp_port = free_port(), free_port()
        settings = dataclasses.replace(load_settings(ROOT / "devguard.toml"), port=port, database=tmp_path / "ui.db", **overrides)
        server = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="warning"))
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1):
                    break
            except Exception:
                time.sleep(0.05)
        conn = db.connect(settings.database)
        try:
            seed(conn)
        finally:
            conn.close()
        chrome = subprocess.Popen(
            [chrome_bin, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
             f"--user-data-dir={tmp_path / 'chrome-profile'}", f"--remote-debugging-port={cdp_port}", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            targets = None
            for _ in range(100):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{cdp_port}/json/list", timeout=1) as resp:
                        targets = [t for t in json.loads(resp.read()) if t.get("type") == "page"]
                        if targets:
                            break
                except Exception:
                    time.sleep(0.05)
            assert targets, "No Chrome page target found"
            cdp = CDPClient(targets[0]["webSocketDebuggerUrl"])
            cdp.call("Page.enable")
            cdp.call("Runtime.enable")
            cdp.call("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=mobile)
            yield cdp, f"http://127.0.0.1:{port}"
        finally:
            chrome.kill()
            chrome.wait()
            server.should_exit = True
            thread.join(timeout=5)


def go(cdp, base, route, ready="!!document.querySelector('#app h1')"):
    cdp.call("Page.navigate", url="about:blank")
    cdp.call("Page.navigate", url=f"{base}/#{route}")
    cdp.wait_for(ready)


def seed_scan(conn, target, findings=0, title="Finding", rule="CVE-2026-{:05d}"):
    """A completed scan with `findings` dependency findings."""
    from devguard import db

    sid = db.create_scan(conn, target, None)
    db.insert_findings(conn, [dict(
        scan_id=sid, scanner="trivy-dependency", category="dependency", rule_or_vulnerability_id=rule.format(i),
        title=f"{title} {i}", severity="medium", original_severity="MEDIUM", affected_target="package-lock.json",
        file_path="package-lock.json", package_name="left-pad", installed_version="1.0.0", description="d",
        remediation="r", fingerprint=f"{sid:08d}{i:056d}", first_seen=db.utcnow(), occurrences=1)
        for i in range(findings)])
    for scanner in ("trivy-dependency", "gitleaks", "trivy-config"):
        db.update_scanner_run(conn, sid, scanner, status="success",
                              findings_count=findings if scanner == "trivy-dependency" else 0)
    db.update_scan(conn, sid, status="completed", started_at=db.utcnow(), finished_at=db.utcnow(),
                   elapsed_ms=100, risk_score=2 * findings)
    return sid


APP_TEXT = "(document.getElementById('app')?.textContent ?? '')"


@pytest.mark.integration
def test_browser_compare_never_preselects_the_same_scan_twice():
    """H1: with one scan per project, Compare chose the newest scan on both sides."""
    def seed(conn):
        seed_scan(conn, "/srv/one")
        seed_scan(conn, "/srv/two")

    with open_app(seed) as (cdp, base):
        go(cdp, base, "/compare", "!!document.getElementById('head')")
        assert cdp.eval("[document.getElementById('base').value, document.getElementById('head').value]") == ["", ""]
        cdp.wait_for(f"{APP_TEXT}.includes('Scan the same project twice to compare')")
        assert not cdp.eval(f"{APP_TEXT}.includes('Choose two different scans')")


@pytest.mark.integration
def test_browser_every_finding_is_reachable_in_a_long_list():
    """H2: 620 findings were announced as shown, but the table ended at 500."""
    with open_app(lambda conn: seed_scan(conn, "/srv/big", findings=620)) as (cdp, base):
        rows = "document.querySelectorAll('section[aria-label=\"Findings\"] tbody tr').length"
        go(cdp, base, "/scans/1?view=all", f"{rows} > 0")
        assert cdp.eval(rows) == 100
        assert cdp.eval(f"{APP_TEXT}.includes('Showing 100 of 620')")
        for expected in (200, 300, 400, 500, 600, 620):
            cdp.real_click("button", "Show more")
            cdp.wait_for(f"{rows} === {expected}")
            assert cdp.eval(f"{APP_TEXT}.includes('Showing {expected} of 620')")
        assert not cdp.eval("[...document.querySelectorAll('button')].some(b => b.textContent === 'Show more')")
        titles = "new Set([...document.querySelectorAll('section[aria-label=\"Findings\"] tbody button.linklike')].map(b => b.textContent)).size"
        assert cdp.eval(titles) == 620


@pytest.mark.integration
def test_browser_theme_choice_is_applied_and_remembered():
    with open_app(lambda conn: seed_scan(conn, "/srv/app", findings=2)) as (cdp, base):
        cdp.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "light"}])
        go(cdp, base, "/")
        theme = "document.documentElement.dataset.theme"
        background = "getComputedStyle(document.body).backgroundColor"
        choose = ("(() => {{ const s = document.getElementById('theme'); s.value = '{}';"
                  " s.dispatchEvent(new Event('change', {{ bubbles: true }})); }})()")
        assert cdp.eval("document.getElementById('theme').value") == "system"
        assert (cdp.eval(theme), cdp.eval(background)) == ("light", "rgb(243, 245, 247)")
        cdp.call("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "dark"}])
        cdp.wait_for(f"{theme} === 'dark'")                       # System follows the computer
        cdp.eval(choose.format("light"))
        assert cdp.eval(theme) == "light"
        go(cdp, base, "/history")                                  # a new page load keeps the choice
        assert (cdp.eval(theme), cdp.eval("document.getElementById('theme').value")) == ("light", "light")
        cdp.eval(choose.format("dark"))
        assert (cdp.eval(theme), cdp.eval(background)) == ("dark", "rgb(18, 22, 29)")


@pytest.mark.integration
def test_browser_new_scan_starts_with_nothing_selected():
    """H3: the first folder used to be filled in without asking."""
    with open_app(lambda conn: None) as (cdp, base):
        go(cdp, base, "/scans/new")
        assert cdp.eval("[document.getElementById('picker').value, document.getElementById('target').value]") == ["", ""]


@pytest.mark.integration
def test_browser_desktop_layout_fixes():
    """H4: no table is cut off on Evaluation; H5: IDs stay on one line; H7: the footer covers nothing."""
    from devguard import db

    scans = {name: {"id": 1, "status": "completed", "elapsed_ms": 61234, "risk_score": 145, "incomplete": False,
                    "by_category": {c: {"status": "success", "count": 22} for c in ("dependency", "secret", "config")}}
             for name in ("vulnerable", "vulnerable_repeat", "fixed")}
    results = {"checks": [], "scans": scans, "comparison": None,
               "environment": {"os": "macOS-27.2-arm64-arm-64bit", "python": "3.12.16", "trivy": "0.76.2", "gitleaks": "8.30.1"}}

    def seed(conn):
        seed_scan(conn, "/srv/app", findings=40, title="A long advisory title that needs the width of its column " * 3)
        run_id = db.create_evaluation_run(conn)
        db.update_evaluation_run(conn, run_id, status="passed", results_json=json.dumps(results))

    with open_app(seed) as (cdp, base):
        go(cdp, base, "/evaluation", f"{APP_TEXT}.includes('Fixture scans')")
        cut = "[...document.querySelectorAll('.table-wrap')].filter(w => w.scrollWidth > w.clientWidth).length"
        assert cdp.eval(cut) == 0

        go(cdp, base, "/scans/1?view=all", "document.querySelectorAll('.finding-id').length > 0")
        assert cdp.eval(cut) == 0
        assert cdp.eval("[...document.querySelectorAll('.finding-id')].every("
                        "e => e.offsetHeight <= parseFloat(getComputedStyle(e).lineHeight) + 1)")
        assert cdp.eval("getComputedStyle(document.querySelector('footer')).position") == "static"
        assert cdp.eval("document.querySelector('footer').getBoundingClientRect().top >="
                        " document.querySelector('main').getBoundingClientRect().bottom - 1")


@pytest.mark.integration
def test_browser_cards_hold_their_labels_and_number_headers_align():
    """The 'Incomplete — …' label stuck out of the risk card; headings of number columns were left-aligned."""
    from devguard import db

    def seed(conn):
        sid = seed_scan(conn, "/srv/app", findings=1)
        db.update_scanner_run(conn, sid, "gitleaks", status="not_installed", findings_count=None, error_message="not found")
        db.update_scan(conn, sid, status="partial")

    with open_app(seed) as (cdp, base):
        go(cdp, base, "/scans/1?view=details", f"{APP_TEXT}.includes('Incomplete — 1 scanner(s) did not run')")
        assert cdp.eval("[...document.querySelectorAll('.card')].filter(c => c.scrollWidth > c.clientWidth).length") == 0
        assert cdp.eval("[...document.querySelectorAll('.card .badge')].every(b =>"
                        " b.getBoundingClientRect().right <= b.closest('.card').getBoundingClientRect().right)")
        go(cdp, base, "/history", "document.querySelectorAll('tbody td.num').length > 0")
        assert cdp.eval("[...document.querySelectorAll('tbody tr:first-child td.num')].every(td =>"
                        " getComputedStyle(td.closest('table').tHead.rows[0].cells[td.cellIndex]).textAlign === 'right')")


@pytest.mark.integration
def test_browser_add_scan_and_remove_a_project(tmp_path):
    """A folder outside the allowed roots: added, scanned and removed from the interface alone."""
    folder = tmp_path / "shop api"
    folder.mkdir()
    (folder / "package-lock.json").write_text("{}")
    none = {"trivy": "trivy-not-installed", "gitleaks": "gitleaks-not-installed"}     # quick, and shows the warning
    with open_app(lambda conn: None, **none) as (cdp, base):
        go(cdp, base, "/")
        assert cdp.eval("document.querySelector('h1').textContent") == "Projects"
        cdp.wait_for(f"{APP_TEXT}.includes('Your code is not uploaded')")
        assert cdp.eval(f"{APP_TEXT}.includes('Gitleaks is not installed')")
        # One primary button: the page's own, not the one in the menu as well.
        colour = "getComputedStyle(document.querySelector('{}')).backgroundColor"
        assert cdp.eval(colour.format("main .btn.primary")) != cdp.eval(colour.format("nav a.nav-new"))

        cdp.real_click("main .btn.primary", "Add your project")
        cdp.wait_for("document.activeElement?.id === 'target'")
        cdp.real_type("#target", f'  "{folder}" ')
        cdp.real_click("#confirm")
        cdp.real_click('button[type="submit"]', "Scan")
        cdp.wait_for("document.querySelector('.scan-meta')?.textContent?.startsWith('Scan #1 ')")

        go(cdp, base, "/", f"{APP_TEXT}.includes('Scan failed, result unknown')")
        assert cdp.eval("document.querySelector('.projects h3 a[href=\"#/scans/1\"]').textContent") == "shop api"
        assert not cdp.eval(f"{APP_TEXT}.includes('Add your project')")

        go(cdp, base, "/scans/new")      # a known project is not asked for permission again
        cdp.eval("""(() => { const s = document.getElementById('picker'); s.selectedIndex = 1;
                     s.dispatchEvent(new Event('change', { bubbles: true })); })()""")
        assert cdp.eval("document.getElementById('confirm').getClientRects().length") == 0
        cdp.real_click('button[type="submit"]', "Scan")
        cdp.wait_for("document.querySelector('.scan-meta')?.textContent?.startsWith('Scan #2 ')")

        go(cdp, base, "/", f"{APP_TEXT}.includes('Scan failed, result unknown')")
        cdp.eval("window.confirm = () => true")
        cdp.real_click("button.linklike", "Remove")
        cdp.wait_for(f"{APP_TEXT}.includes('Past projects (1)')")
        go(cdp, base, "/scans/2")        # its scans are kept
        assert cdp.eval("document.querySelector('.scan-meta').textContent").startswith("Scan #2")


@pytest.mark.integration
def test_browser_project_columns_line_up_in_every_row():
    """Rows with other buttons (Remove, Scan again, Open) used to start their columns elsewhere."""
    def seed(conn):
        seed_scan(conn, str(ROOT / "fixtures" / "vulnerable-app"), findings=3)     # sample, scanned
        seed_scan(conn, "/srv/gone")                                               # past project

    with open_app(seed) as (cdp, base):
        go(cdp, base, "/", "document.querySelectorAll('.project').length === 3")
        cdp.eval("document.querySelectorAll('details').forEach(d => { d.open = true; })")
        for part in (".project-state", ".project-actions"):
            assert cdp.eval(f"new Set([...document.querySelectorAll('.project {part}')]"
                            ".map(e => Math.round(e.getBoundingClientRect().left))).size") == 1


def seed_recorded(conn, target, skip=()):
    """The recorded reports of vulnerable-app stored as one scan; categories in `skip` did not run."""
    from devguard import db
    from devguard.adapters.gitleaks_secret import GitleaksSecretAdapter
    from devguard.adapters.trivy_config import TrivyConfigAdapter
    from devguard.adapters.trivy_dependency import TrivyDependencyAdapter
    from devguard.engine.normalize import to_findings
    from devguard.engine.risk import risk_score

    sid = db.create_scan(conn, target, None)
    for adapter, name in ((TrivyDependencyAdapter(), "trivy_dependency"), (GitleaksSecretAdapter(), "gitleaks"),
                          (TrivyConfigAdapter(), "trivy_config")):
        if adapter.category in skip:
            db.update_scanner_run(conn, sid, adapter.name, status="not_installed", error_message="not found on PATH")
            continue
        report = json.loads((ROOT / "tests" / "samples" / f"{name}_vulnerable-app.json").read_text())
        rows = to_findings(adapter.parse(report, Path("fixtures/vulnerable-app")), adapter.name, adapter.category)
        db.insert_findings(conn, [{**r, "scan_id": sid, "first_seen": db.utcnow()} for r in rows])
        db.update_scanner_run(conn, sid, adapter.name, status="success", findings_count=len(rows))
    db.update_scan(conn, sid, status="partial" if skip else "completed", started_at=db.utcnow(), finished_at=db.utcnow(),
                   elapsed_ms=900, risk_score=risk_score(db.get_findings(conn, sid), {}))
    return sid


HEADLINE = "document.querySelector('.headline')?.textContent"


@pytest.mark.integration
def test_browser_fix_list_leads_the_result():
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api")) as (cdp, base):
        go(cdp, base, "/scans/1", "document.querySelectorAll('.fix').length > 0")
        assert cdp.eval("document.querySelector('h1').textContent") == "shop-api"
        assert cdp.eval('document.querySelector(\'nav a[data-nav="projects"]\').getAttribute("aria-current")') == "page"
        assert cdp.eval(HEADLINE) == "7 things to fix"
        areas = cdp.eval("[...document.querySelectorAll('.area-card')].map(c => [c.querySelector('.area-label').textContent,"
                         " c.querySelector('.area-value').textContent, c.querySelector('.area-note').textContent])")
        assert areas == [
            ["Packages", "22 problems", "3 updates fix all of them"],
            ["Passwords and keys", "4 problems", "in 2 files"],
            ["Configuration files", "23 problems", "in 2 files"],
        ]
        assert cdp.eval("Boolean(document.querySelector('.severity-box svg.chart.bar'))") is True
        assert not cdp.eval(f"{APP_TEXT}.includes('Risk 145')")                # risk moved to Scan details
        assert cdp.eval("document.querySelectorAll('.fix').length") == 7
        assert cdp.eval("document.querySelector('.start-here h3').textContent") == "Update minimist from 1.2.0 to 1.2.6 or newer"
        assert "2 known security problems. The worst one is critical." in cdp.eval("document.querySelector('.start-here').textContent")
        assert "Press Scan again to check that it worked." in cdp.eval("document.querySelector('.start-here').textContent")
        assert cdp.eval("document.querySelector('.after-heading')?.textContent") == "After that"
        assert cdp.eval("document.querySelectorAll('.fix code.command').length") == 3
        assert not cdp.eval(f"{APP_TEXT}.includes('Since scan')")              # there is no earlier scan
        assert cdp.eval("[...document.querySelectorAll('.fix .mark button')].map(b => b.textContent)") == [
            "Mark both as false alarms", "Mark both as false alarms", "Mark all 19 as false alarms", "Mark all 4 as false alarms"]

        cdp.real_click(".fix summary", "Show findings")
        cdp.wait_for("document.querySelectorAll('.start-here .fix-findings li').length === 2")
        assert cdp.eval("[...document.querySelectorAll('.fix-findings .badge')].every(b => b.offsetHeight < 30 && b.offsetWidth < 110)")
        cdp.real_click(".start-here .fix-findings button")
        cdp.wait_for("Boolean(document.querySelector('.drawer h2'))")
        cdp.real_key("Escape", "Escape", 27)

        cdp.real_click('button[role="tab"]', "All findings")
        rows = "document.querySelectorAll('section[aria-label=\"Findings\"] tbody tr').length"
        cdp.wait_for(f"{rows} === 49")
        assert "view=all" in cdp.eval("location.hash")
        assert cdp.eval("[...document.querySelectorAll('button')].find(b => b.textContent === 'Clear filters').hidden") is True
        cdp.real_click("label", "Critical")
        cdp.wait_for(f"{rows} === 1")
        cdp.real_click("button", "Clear filters")
        cdp.wait_for(f"{rows} === 49")
        assert cdp.eval("document.querySelectorAll('fieldset input:checked').length") == 0
        cdp.real_click('button[role="tab"]', "Scan details")
        cdp.wait_for(f"{APP_TEXT}.includes('Trivy (configuration files)')")
        cdp.real_click(".risk-why summary", "Why?")
        assert cdp.eval(f"{APP_TEXT}.includes('145 = 1 critical × 10 + 19 high × 5 + 11 medium × 2 + 18 low × 1')")


@pytest.mark.integration
def test_browser_copy_works_or_says_that_it_did_not():
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api")) as (cdp, base):
        go(cdp, base, "/scans/1", "document.querySelectorAll('.fix').length > 0")
        command = 'npm install "minimist@^1.2.6"'
        cdp.eval("""Object.defineProperty(navigator, 'clipboard', { configurable: true,
                    value: { writeText: async (t) => { window.copied = t; } } })""")
        cdp.real_click(".fix button", "Copy")
        cdp.wait_for("document.querySelector('.fix button').textContent === 'Copied'")
        assert cdp.eval("window.copied") == command
        cdp.eval("Object.defineProperty(navigator, 'clipboard', { configurable: true, value: undefined })")
        cdp.real_click(".fix button")
        cdp.wait_for("document.querySelector('.fix [role=\"status\"]').textContent.startsWith('Could not copy')")
        assert cdp.eval("getSelection().toString()") == command


@pytest.mark.integration
def test_browser_result_says_what_changed_and_what_was_not_checked():
    from devguard import db

    def seed(conn):
        seed_recorded(conn, "/srv/shop-api")
        second = seed_recorded(conn, "/srv/shop-api", skip=("secret",))
        conn.execute("DELETE FROM findings WHERE scan_id=? AND category='dependency'", (second,))
        db.update_scanner_run(conn, second, "trivy-dependency", findings_count=0)

    with open_app(seed) as (cdp, base):
        go(cdp, base, "/scans/2", f"!!({HEADLINE})")
        assert cdp.eval(HEADLINE) == "At least 2 things to fix. One part was not checked."
        since = cdp.eval("document.querySelector('.since').textContent")
        assert since == "Since scan #1: 22 fixed, 0 new, 23 still there. Passwords and keys could not be compared. See the details"
        assert not cdp.eval("document.querySelector('.since').classList.contains('ok')")
        secret_box = cdp.eval("document.querySelector('[data-area=\"secret\"]').textContent")
        assert "Not checked" in secret_box
        assert "We do not know if there are any problems here. Gitleaks was not installed." in secret_box
        assert cdp.eval("document.querySelector('[data-area=\"secret\"]').classList.contains('warn')") is True
        assert cdp.eval("document.querySelector('.severity-note')?.textContent") == "Covers only the checked parts."
        cdp.real_click(".since a")
        cdp.wait_for("document.querySelector('h1')?.textContent === 'Compare scans'")
        assert cdp.eval("location.hash") == "#/compare?base=1&head=2"


ENV_ROW = "[...document.querySelectorAll('.fix')].find(x => x.textContent.includes('.env.example'))"
ROW_UNDO = "[...document.querySelectorAll('.fix button')].some(b => b.textContent === 'Undo')"
UNDO = "[...document.querySelectorAll('#toast button')].some(b => b.textContent === 'Undo')"
FIXES = "document.querySelectorAll('.fix').length"
PRESSED = "[...document.querySelectorAll('.statuses button')].filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.textContent).join()"
SAVING_FAILS = """(() => { const real = window.fetch; window.realFetch = real;
    window.fetch = (url, o) => (o?.method === 'PUT' ? Promise.reject(new TypeError('down')) : real(url, o)); })()"""


def stored(cdp, scan_id=1):
    """[id, status, note] of every finding, read from the API."""
    return cdp.eval(f"fetch('/api/scans/{scan_id}/findings?triage=all&limit=2000').then(r => r.json())"
                    ".then(d => d.items.map(f => [f.id, f.triage_status, f.triage_note]))")


@pytest.mark.integration
def test_browser_sample_secrets_become_false_alarms_in_one_click_and_back():
    """Done criterion of A4: both findings of .env.example with one click, and back."""
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api"), height=800) as (cdp, base):
        go(cdp, base, "/scans/1", f"{FIXES} === 7")
        before = stored(cdp)
        assert cdp.eval("""(() => { const li = [...document.querySelectorAll('.fix')].find(x => x.textContent.includes('.env.example'));
            const b = [...li.querySelectorAll('button')].find(x => x.textContent === 'Mark both as false alarms');
            return Boolean(b) && !b.closest('details') && b.offsetHeight > 0; })()""")
        cdp.real_click('.fix button[aria-label$=".env.example"]', "Mark both as false alarms")
        cdp.wait_for(f"{HEADLINE}.startsWith('6 things') && {ROW_UNDO}")
        shown_at = time.monotonic()
        assert cdp.eval(FIXES) == 7                              # the row stays until the Undo is over
        assert cdp.eval(f"{ENV_ROW}.querySelector('.marked').textContent") == "Marked as false alarm"
        assert cdp.eval(f"{ENV_ROW}.querySelector('.marked').getAttribute('role')") == "status"
        assert cdp.eval("document.querySelector('[data-area=\"secret\"] .area-value').textContent") == "2 problems"
        assert cdp.eval("document.querySelector('[data-area=\"secret\"] .area-note').textContent") == "in 1 file"
        assert "High 17" in cdp.eval("document.querySelector('.severity-box .legend').textContent")
        assert sum(status == "false_positive" for _, status, _ in stored(cdp)) == 2
        assert time.monotonic() - shown_at < 5, "the machine is too slow to judge the six seconds"
        cdp.real_click(".fix button", "Undo")
        cdp.wait_for(f"{HEADLINE}.startsWith('7 things')")
        assert cdp.eval(FIXES) == 7 and stored(cdp) == before
        assert cdp.eval("document.querySelector('[data-area=\"secret\"] .area-value').textContent") == "4 problems"
        assert "High 19" in cdp.eval("document.querySelector('.severity-box .legend').textContent")

        cdp.real_click('.fix button[aria-label$=".env.example"]', "Mark both as false alarms")
        cdp.wait_for(ROW_UNDO)
        start = time.monotonic()
        cdp.wait_for(f"{FIXES} === 6 && !({ROW_UNDO})")
        assert 5 < time.monotonic() - start < 8
        assert not cdp.eval(f"Boolean({ENV_ROW})")


@pytest.mark.integration
def test_browser_a_mark_that_cannot_be_saved_changes_nothing():
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api"), height=800) as (cdp, base):
        go(cdp, base, "/scans/1", f"{FIXES} === 7")
        before = stored(cdp)
        cdp.eval(SAVING_FAILS)
        cdp.real_click('.fix button[aria-label$=".env.example"]', "Mark both as false alarms")
        cdp.wait_for("document.querySelector('.fix [role=\"alert\"]:not(:empty)')?.textContent.startsWith('Not saved.')")
        assert cdp.eval(FIXES) == 7 and not cdp.eval(UNDO)
        assert cdp.eval("document.querySelector('.fix button[aria-label$=\".env.example\"]').disabled") is False

        cdp.real_click(".fix summary", "Show findings")
        cdp.wait_for("Boolean(document.querySelector('.fix-findings button'))")
        cdp.real_click(".fix-findings button")
        cdp.wait_for(f"{PRESSED} === 'Open'")
        cdp.real_click(".statuses button", "False alarm")
        cdp.wait_for("document.querySelector('.drawer .banner.error')?.textContent.startsWith('Not saved.')")
        assert cdp.eval(PRESSED) == "Open" and not cdp.eval(UNDO)
        cdp.eval("window.fetch = window.realFetch")
        assert stored(cdp) == before


@pytest.mark.integration
def test_browser_drawer_marks_at_once_and_undo_restores_status_and_note():
    from devguard import db

    def seed(conn):
        seed_recorded(conn, "/srv/shop-api")
        first = db.load_findings(conn, db.get_scan(conn, 1))[0]
        db.set_triage(conn, "/srv/shop-api", first["fingerprint"], "acknowledged", "waiting for a release")

    with open_app(seed, width=1280, height=800) as (cdp, base):
        go(cdp, base, "/scans/1?view=all", "document.querySelectorAll('tbody button.linklike').length === 49")
        cdp.real_click("tbody button.linklike")
        cdp.wait_for(f"{PRESSED} === 'Known, fix later'")
        # All three buttons are on the screen, uncovered, before anybody scrolls.
        assert cdp.eval("""(() => { const all = [...document.querySelectorAll('.statuses button')];
            return document.querySelector('.drawer').scrollTop === 0 && all.map(b => b.textContent).join('|') === 'Open|Known, fix later|False alarm'
              && all.every(b => { const r = b.getBoundingClientRect();
                return r.top >= 0 && r.bottom <= 800 && r.left >= 0 && r.right <= 1280 && document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2) === b; }); })()""")
        assert cdp.eval("document.querySelector('.drawer details').open") is False
        assert cdp.eval("document.querySelector('.drawer form').textContent.includes('Do not paste secret values here.')")
        before = stored(cdp)

        cdp.real_type("#triage-note", "only used in tests")
        cdp.real_click(".statuses button", "False alarm")
        cdp.wait_for(f"{UNDO} && {PRESSED} === 'False alarm'")
        assert [f[1:] for f in stored(cdp) if f[1] != "open"] == [["false_positive", "only used in tests"]]
        cdp.real_click("#toast button", "Undo")                  # not covered by the drawer
        cdp.wait_for(f"{PRESSED} === 'Known, fix later' && document.querySelector('#triage-note').value === 'waiting for a release'")
        assert stored(cdp) == before

        # A new change closes the previous Undo: the one that is shown belongs to the last change only.
        cdp.real_click(".statuses button", "False alarm")
        cdp.wait_for("document.querySelector('#toast').textContent.includes('“False alarm”')")
        cdp.real_click(".statuses button", "Open")
        cdp.wait_for("document.querySelector('#toast').textContent.includes('“Open”')")
        assert cdp.eval("document.querySelectorAll('#toast button').length") == 1
        cdp.real_click("#toast button", "Undo")
        cdp.wait_for(f"{PRESSED} === 'False alarm'")

        title = "document.querySelector('.drawer h2')?.textContent"
        page = "document.querySelector('.drawer-head a').getAttribute('href')"
        first = cdp.eval(page)
        assert cdp.eval("[...document.querySelectorAll('.drawer-head button')].map(b => [b.textContent, b.disabled])") == [
            ["Previous", True], ["Next", False], ["Close", False]]
        cdp.real_click(".drawer-head button", "Next")
        cdp.wait_for(f"{page} !== '{first}' && Boolean({title})")
        cdp.real_click(".drawer-head button", "Previous")
        cdp.wait_for(f"{page} === '{first}' && Boolean({title})")


@pytest.mark.integration
def test_browser_drawer_and_undo_fit_a_phone():
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api"), width=375, height=812, mobile=True) as (cdp, base):
        go(cdp, base, "/scans/1", f"{FIXES} === 7")
        cdp.real_click(".fix summary", "Show findings")
        cdp.wait_for("Boolean(document.querySelector('.fix-findings button'))")
        cdp.real_click(".fix-findings button")
        cdp.wait_for("Boolean(document.querySelector('.statuses'))")
        cdp.real_click(".statuses button", "Known, fix later")
        cdp.wait_for(UNDO)
        assert cdp.eval("""(() => { const d = document.querySelector('.drawer'), t = document.querySelector('.toast').getBoundingClientRect();
            return d.scrollWidth <= d.clientWidth && t.left >= 0 && t.right <= 375 && t.bottom <= 812; })()""")
        cdp.real_click('.drawer button[type="submit"]', "Save note")   # the message does not cover it


@pytest.mark.integration
@pytest.mark.parametrize("block", ["center", "end"])
def test_browser_a_double_click_marks_only_the_row_that_was_clicked(block):
    """The next file moved under the mouse, so the second click of a double click marked src/config.js as well.

    "end" puts the button at the bottom edge, where the Undo message of other changes appears."""
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api"), width=1280, height=800) as (cdp, base):
        go(cdp, base, "/scans/1", f"{FIXES} === 7")
        box = "(() => { const r = " + ENV_ROW + ".getBoundingClientRect(); return [Math.round(r.top + scrollY), Math.round(r.height)]; })()"
        x, y = cdp.eval(f"""(() => {{ const b = {ENV_ROW}.querySelector('.mark button'); b.scrollIntoView({{ block: '{block}' }});
            const r = b.getBoundingClientRect(); return [Math.round(r.left + r.width / 2), Math.round(r.top + r.height / 2)]; }})()""")
        height = cdp.eval(box)[1]
        for pause in (0.2, 0):
            cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)
            cdp.call("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)
            cdp.call("Input.dispatchMouseEvent", type="mouseReleased", x=x, y=y, button="left", clickCount=1)
            time.sleep(pause)
        cdp.wait_for(f"{HEADLINE}.startsWith('6 things')")
        time.sleep(0.5)                                          # a wrong second mark would be saved by now
        marked = [f for f in stored(cdp) if f[1] != "open"]
        assert [f[1] for f in marked] == ["false_positive"] * 2
        assert cdp.eval(FIXES) == 7 and cdp.eval(box)[1] == height and cdp.eval(ROW_UNDO)
        assert cdp.eval(f"{ENV_ROW}.textContent.includes('Marked as false alarm')")
        assert cdp.eval("[...document.querySelectorAll('.marked')].filter(m => m.textContent).length") == 1
        cdp.wait_for(f"{FIXES} === 6")


@pytest.mark.integration
def test_browser_the_drawer_gives_the_same_fix_as_the_list():
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api"), height=800) as (cdp, base):
        go(cdp, base, "/scans/1", f"{FIXES} === 7")
        title, command = cdp.eval("""(() => { const li = [...document.querySelectorAll('.fix')].find(x => x.textContent.includes('express from 4.16.0'));
            return [li.querySelector('h3').textContent, li.querySelector('code').textContent]; })()""")
        assert command == 'npm install "express@^4.20.0"'
        cdp.real_click('button[role="tab"]', "All findings")
        cdp.wait_for("document.querySelectorAll('tbody button.linklike').length === 49")
        cdp.eval("[...document.querySelectorAll('tbody tr')].find(r => r.textContent.includes('qs@6.5.1')).querySelector('button').click()")
        cdp.wait_for("Boolean(document.querySelector('.remediation'))")
        shown = cdp.eval("document.querySelector('.remediation').innerText")
        assert title in shown and "Comes in through express 4.16.0" in shown and "Upgrade qs" not in shown
        assert cdp.eval("document.querySelector('.remediation code').textContent") == command
        cdp.eval("""Object.defineProperty(navigator, 'clipboard', { configurable: true,
                    value: { writeText: async (t) => { window.copied = t; } } })""")
        cdp.real_click(".remediation button", "Copy")
        cdp.wait_for(f"window.copied === {json.dumps(command)}")
        assert cdp.eval("document.querySelector('.drawer details').open") is False
        assert cdp.eval("document.querySelector('.drawer details').textContent.includes('Fixed version')")


@pytest.mark.integration
def test_browser_an_unsaved_note_is_saved_before_the_finding_is_left():
    with open_app(lambda conn: seed_recorded(conn, "/srv/shop-api"), height=800) as (cdp, base):
        go(cdp, base, "/scans/1?view=all", "document.querySelectorAll('tbody button.linklike').length === 49")
        page = "document.querySelector('.drawer-head a')?.getAttribute('href')"
        notes = lambda: [f[2] for f in stored(cdp) if f[2]]
        cdp.real_click("tbody button.linklike")
        cdp.wait_for("Boolean(document.querySelector('#triage-note'))")
        first = cdp.eval(page)
        cdp.real_type("#triage-note", "one")
        cdp.real_click(".drawer-head button", "Next")
        cdp.wait_for(f"{page} !== '{first}' && Boolean(document.querySelector('#triage-note'))")
        assert notes() == ["one"]
        cdp.real_type("#triage-note", "two")
        cdp.real_click(".drawer-head button", "Previous")
        cdp.wait_for(f"{page} === '{first}' && document.querySelector('#triage-note')?.value === 'one'")
        assert sorted(notes()) == ["one", "two"]

        cdp.real_type("#triage-note", "three")
        cdp.eval(SAVING_FAILS)
        for button in ("Next", "Close"):
            cdp.eval("document.querySelector('.drawer .banner.error')?.remove()")
            cdp.real_click(".drawer-head button", button)
            cdp.wait_for("document.querySelector('.drawer .banner.error')?.textContent.startsWith('The note is not saved')")
            assert cdp.eval(page) == first and cdp.eval("document.querySelector('#triage-note').value") == "three"
            assert cdp.eval("""(() => { const r = document.querySelector('.drawer .banner.error').getBoundingClientRect();
                return r.top >= 0 && r.bottom <= 800; })()""")
        cdp.eval("window.fetch = window.realFetch")
        assert sorted(notes()) == ["one", "two"]
        cdp.real_click(".drawer-head button", "Close")
        cdp.wait_for("!document.querySelector('.drawer')")
        assert sorted(notes()) == ["three", "two"]


# ------------------------------------------------------------------ fixes before the user sessions

LIST_LINE = "document.querySelector('section[aria-label=\"Findings\"] p[role=\"status\"]')?.textContent"
TAB_TEXTS = "[...document.querySelectorAll('{} [role=\"tab\"]')].map(b => b.textContent)"
SINCE = "document.querySelector('.since')?.textContent"


def mark_env_example(conn, target, only=2):
    """The findings of .env.example are stored as false alarms; `only` limits how many."""
    from devguard import db

    rows = [f for f in db.get_findings(conn, 1) if f["file_path"] == ".env.example"]
    assert len(rows) == 2
    for f in rows[:only]:
        db.set_triage(conn, target, f["fingerprint"], "false_positive", None)


@pytest.mark.integration
@pytest.mark.parametrize("theme", ["light", "dark"])
def test_browser_a_marked_row_looks_done_until_it_is_undone(theme):
    def seed(conn):
        seed_recorded(conn, "/srv/shop-api")
        seed_recorded(conn, "/srv/shop-api")                     # with a "Since scan" line above the list

    look = f"""(() => {{
        const rgb = (c) => c.match(/[\\d.]+/g).slice(0, 3).map(Number);
        const light = (c) => {{ const [r, g, b] = rgb(c).map(v => v / 255).map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
            return 0.2126 * r + 0.7152 * g + 0.0722 * b; }};
        const contrast = (a, b) => {{ const [x, y] = [light(a), light(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); }};
        const row = {ENV_ROW}, css = (q) => getComputedStyle(row.querySelector(q)), card = getComputedStyle(row).backgroundColor;
        const title = css('h3').color, badge = css('.badge');
        const places = [...document.querySelectorAll('.fix')].flatMap(li => [li, ...li.querySelectorAll('h3, .badge, .mark, summary, .fix-count')])
            .map(e => {{ const r = e.getBoundingClientRect(); return [r.left + scrollX, r.top + scrollY, r.width, r.height].map(Math.round).join(); }});
        return {{ title, badge: [badge.color, badge.backgroundColor], muted: css('.fix-count').color,
            contrast: Math.min(contrast(title, card), contrast(badge.color, badge.backgroundColor)), places,
            others: [...document.querySelectorAll('.fix')].filter(x => x !== row).map(x => [getComputedStyle(x.querySelector('h3')).color,
                getComputedStyle(x.querySelector('.badge')).color].join()) }}; }})()"""
    with open_app(seed, width=1280, height=800) as (cdp, base):
        go(cdp, base, "/scans/2", f"{FIXES} === 7")
        cdp.eval(f"document.documentElement.dataset.theme = '{theme}'")
        before = cdp.eval(look)
        assert before["title"] != before["muted"]

        cdp.real_click('.fix button[aria-label$=".env.example"]', "Mark both as false alarms")
        cdp.wait_for(f"{HEADLINE}.startsWith('6 things') && {ROW_UNDO}")
        marked = cdp.eval(look)
        assert marked["title"] == marked["muted"] and marked["badge"][0] == marked["muted"]
        assert marked["badge"] != before["badge"] and marked["contrast"] >= 4.5
        assert marked["others"] == before["others"]
        assert marked["places"] == before["places"]
        assert cdp.eval("""(() => { const b = [...document.querySelectorAll('.fix button')].find(x => x.textContent === 'Undo'), c = getComputedStyle(b);
            return c.opacity === '1' && c.visibility === 'visible' && c.color === getComputedStyle(document.body).color; })()""")

        cdp.real_click(".fix button", "Undo")
        cdp.wait_for(f"{HEADLINE}.startsWith('7 things') && !({ROW_UNDO})")
        assert cdp.eval(look) == before


@pytest.mark.integration
def test_browser_the_numbers_of_findings_agree_when_some_are_false_alarms():
    def seed(conn):
        seed_recorded(conn, "/srv/shop-api")
        seed_recorded(conn, "/srv/shop-api")

    top, inner = TAB_TEXTS.format('[aria-label="Result"]'), TAB_TEXTS.format('[aria-label="Category"]')
    with open_app(seed) as (cdp, base):
        go(cdp, base, "/scans/2?view=all", f"{LIST_LINE} === 'Showing 49 of 49'")
        assert cdp.eval(SINCE) == "Since scan #1: 0 fixed, 0 new, 49 still there. See the details"
        assert cdp.eval(top)[1] == "All findings49"
        plain = cdp.eval(inner)
        assert plain[0] == "All49" and plain[2] == "Passwords and keys4"

        cdp.real_click('button[role="tab"]', "Fix list")
        cdp.wait_for(f"{FIXES} === 7")
        cdp.real_click('.fix button[aria-label$=".env.example"]', "Mark both as false alarms")
        cdp.wait_for(f"{SINCE} === 'Since scan #1: 0 fixed, 0 new, 49 still there (2 marked as false alarms). See the details'")
        assert cdp.eval(top)[1] == "All findings47"
        cdp.real_click('button[role="tab"]', "All findings")
        cdp.wait_for(f"{LIST_LINE} === 'Showing 47 of 47. 2 false alarms hidden.'")
        assert cdp.eval("document.querySelectorAll('tbody button.linklike').length") == 47
        assert cdp.eval(inner) == ["All47", plain[1], "Passwords and keys2", plain[3]]

        cdp.real_click('button[role="tab"]', "Passwords and keys")
        cdp.wait_for(f"{LIST_LINE} === 'Showing 2 of 2. 2 false alarms hidden.'")
        cdp.real_click('button[role="tab"]', "Packages")         # none of these is a false alarm
        cdp.wait_for(f"/^Showing (\\d+) of \\1$/.test({LIST_LINE})")
        cdp.real_click("[aria-label=\"Category\"] button", "All")
        cdp.wait_for(f"{LIST_LINE} === 'Showing 47 of 47. 2 false alarms hidden.'")
        cdp.real_click("label", "Show false alarms")
        cdp.wait_for(f"{LIST_LINE} === 'Showing 49 of 49'")

    with open_app(lambda conn: (seed(conn), mark_env_example(conn, "/srv/shop-api", only=1))) as (cdp, base):
        go(cdp, base, "/scans/2?view=all", f"{LIST_LINE} === 'Showing 48 of 48. 1 false alarm hidden.'")
        assert "49 still there (1 marked as false alarm)." in cdp.eval(SINCE)


@pytest.mark.integration
@pytest.mark.parametrize("language", ["tr-TR", "en-US"])
def test_browser_dates_are_english_in_every_browser_language(language):
    from devguard import db

    def seed(conn):
        db.update_scan(conn, seed_scan(conn, "/srv/shop-api"), started_at="2026-08-05T14:20:00.000Z")

    with open_app(seed) as (cdp, base):
        cdp.call("Emulation.setTimezoneOverride", timezoneId="UTC")
        cdp.call("Emulation.setLocaleOverride", locale=language)
        go(cdp, base, "/scans/1", "Boolean(document.querySelector('.scan-meta'))")
        # The browser itself would write this date in its own way.
        own = cdp.eval("new Date('2026-08-05T14:20:00Z').toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })")
        assert own != "5 Aug 2026, 14:20"
        assert "5 Aug 2026, 14:20" in cdp.eval("document.querySelector('.scan-meta').textContent")
        go(cdp, base, "/", "Boolean(document.querySelector('.project'))")
        assert "Scanned 5 Aug 2026, 14:20" in cdp.eval(APP_TEXT)
        # "today" with the 24-hour clock.
        when = cdp.eval("""import('/static/js/dom.js').then(m => { const d = new Date(); d.setHours(14, 20, 0, 0); return m.fmtWhen(d.toISOString()); })""")
        assert when == "today 14:20"


@pytest.mark.integration
def test_browser_compare_opens_the_first_list_that_is_not_empty():
    def seed(conn):
        for scan in (1, 2, 3, 4):                                # the secrets are gone in 2 and 3, and back in 4
            assert seed_recorded(conn, "/srv/shop-api") == scan
            if scan in (2, 3):
                conn.execute("DELETE FROM findings WHERE scan_id=? AND category='secret'", (scan,))
        seed_scan(conn, "/srv/empty")
        seed_scan(conn, "/srv/empty")

    active = "document.querySelector('[role=\"tab\"][aria-selected=\"true\"]')?.textContent"
    with open_app(seed) as (cdp, base):
        for base_id, head_id, tab, expected in (
                (3, 4, "", "New4"), (1, 2, "", "Resolved4"), (2, 3, "", "Persistent45"), (5, 6, "", "New0"),
                (2, 3, "&tab=new", "New0"), (3, 4, "&tab=persistent", "Persistent45"), (1, 2, "&tab=other", "Resolved4")):
            go(cdp, base, f"/compare?base={base_id}&head={head_id}{tab}", f"Boolean({active})")
            assert cdp.eval(active) == expected, (base_id, head_id, tab)
            assert cdp.eval("document.querySelectorAll('tbody button.linklike').length") == int("".join(filter(str.isdigit, expected)))

        # The choice is made once: marking a finding keeps the list that is open.
        go(cdp, base, "/compare?base=1&head=2", f"{active} === 'Resolved4'")
        cdp.real_click('button[role="tab"]', "Persistent")
        cdp.wait_for(f"{active} === 'Persistent45'")
        cdp.real_click("tbody button.linklike")
        cdp.wait_for(f"{PRESSED} === 'Open'")
        cdp.real_click(".statuses button", "False alarm")
        cdp.wait_for("document.querySelectorAll('tbody tr.fp').length === 1")
        assert cdp.eval(active) == "Persistent45"


# ------------------------------------------------------------------ result page & v1 look

def area_boxes(cdp):
    return cdp.eval("""[...document.querySelectorAll('.area-card')].map(c => ({
        area: c.dataset.area,
        label: c.querySelector('.area-label').textContent,
        value: c.querySelector('.area-value').textContent,
        note: c.querySelector('.area-note').textContent,
        warn: c.classList.contains('warn'),
        neutral: c.classList.contains('neutral'),
        ok: c.querySelector('.area-value').classList.contains('ok'),
    }))""")


@pytest.mark.integration
def test_browser_every_area_box_and_rescan_state_in_real_chrome():
    """Covers every state of 1.1 (area boxes), 1.2 (severity bar), and 1.3 (rescan message) in Chrome."""
    from devguard import db

    def seed(conn):
        # Scan 1: full vulnerable-app (22 dependency, 4 secret, 23 config)
        assert seed_recorded(conn, "/srv/shop-api") == 1
        # Scan 2: dependencies fixed (0 dependency, 4 secret, 23 config) -> green rescan + "All fixed"
        s2 = seed_recorded(conn, "/srv/shop-api")
        conn.execute("DELETE FROM findings WHERE scan_id=? AND category='dependency'", (s2,))
        db.update_scanner_run(conn, s2, "trivy-dependency", findings_count=0)
        # Scan 3: 1 unfixed dependency added back -> neutral rescan (new > 0) + NOT "updates fix all of them"
        s3 = seed_recorded(conn, "/srv/shop-api")
        conn.execute("DELETE FROM findings WHERE scan_id=? AND category='dependency'", (s3,))
        db.insert_findings(conn, [dict(
            scan_id=s3, scanner="trivy-dependency", category="dependency", rule_or_vulnerability_id="CVE-2026-99999",
            title="Unfixed issue", severity="high", original_severity="HIGH", affected_target="left-pad@1.0.0",
            file_path="package-lock.json", package_name="left-pad", installed_version="1.0.0", fixed_version=None,
            description="d", remediation="r", fingerprint="f" * 64, first_seen=db.utcnow(), occurrences=1)])
        db.update_scanner_run(conn, s3, "trivy-dependency", findings_count=1)

        # Separate project /srv/states:
        # Scan 4: skipped dependency, timed-out secret, clean config (0 findings on first scan -> "No problems found")
        s4 = db.create_scan(conn, "/srv/states", None)
        db.update_scanner_run(conn, s4, "trivy-dependency", status="skipped", findings_count=None,
                              skip_reason="No package-lock.json found")
        db.update_scanner_run(conn, s4, "gitleaks", status="timeout", findings_count=None,
                              error_message="Timed out after 120 seconds")
        db.update_scanner_run(conn, s4, "trivy-config", status="success", findings_count=0)
        db.update_scan(conn, s4, status="partial", started_at=db.utcnow(), finished_at=db.utcnow(), elapsed_ms=200, risk_score=0)

        # Scan 5 of /srv/states: non-overlapping checks (dependency failed, secret clean, config skipped) -> nothing comparable
        s5 = db.create_scan(conn, "/srv/states", None)
        db.update_scanner_run(conn, s5, "trivy-dependency", status="failed", findings_count=None, error_message="exit 2")
        db.update_scanner_run(conn, s5, "gitleaks", status="success", findings_count=0)
        db.update_scanner_run(conn, s5, "trivy-config", status="skipped", findings_count=None,
                              skip_reason="No Dockerfile or YAML manifests found")
        db.update_scan(conn, s5, status="partial", started_at=db.utcnow(), finished_at=db.utcnow(), elapsed_ms=200, risk_score=0)

    with open_app(seed) as (cdp, base):
        # Scan 2: green rescan message + "All fixed" on Packages
        go(cdp, base, "/scans/2", "document.querySelectorAll('.area-card').length === 3")
        assert cdp.eval("document.querySelector('.since').classList.contains('ok')") is True
        assert cdp.eval("document.querySelector('.since strong').textContent") == "It worked: 22 problems are fixed"
        assert "No new problems since scan #1. 4 things are left." in cdp.eval(SINCE)
        assert "See the details" in cdp.eval(SINCE)
        boxes2 = area_boxes(cdp)
        assert boxes2[0] == {
            "area": "dependency", "label": "Packages", "value": "All fixed",
            "note": "22 problems are gone", "warn": False, "neutral": False, "ok": True,
        }
        assert cdp.eval("document.querySelector('.severity-note')") is None

        # Scan 3: new problem introduced -> neutral rescan message, and unfixed package says "in 1 package"
        go(cdp, base, "/scans/3", "document.querySelectorAll('.area-card').length === 3")
        assert cdp.eval("document.querySelector('.since').classList.contains('ok')") is False
        assert cdp.eval(SINCE) == "Since scan #2: 0 fixed, 1 new, 27 still there. See the details"
        boxes3 = area_boxes(cdp)
        assert boxes3[0]["value"] == "1 problem" and boxes3[0]["note"] == "in 1 package"

        # Scan 4: skipped (neutral), timed out (amber Not checked), and clean first scan ("No problems found")
        go(cdp, base, "/scans/4", "document.querySelectorAll('.area-card').length === 3")
        boxes4 = area_boxes(cdp)
        assert boxes4 == [
            {"area": "dependency", "label": "Packages", "value": "Nothing to check",
             "note": "No package-lock.json found.", "warn": False, "neutral": True, "ok": False},
            {"area": "secret", "label": "Passwords and keys", "value": "Not checked",
             "note": "We do not know if there are any problems here. The check took too long.",
             "warn": True, "neutral": False, "ok": False},
            {"area": "config", "label": "Configuration files", "value": "No problems found",
             "note": "Nothing to fix here", "warn": False, "neutral": False, "ok": False},
        ]
        assert cdp.eval("document.querySelector('.severity-note')?.textContent") == "Covers only the checked parts."

        # Scan 5: nothing comparable, failed check, and clean check whose previous scan did not run -> "No problems found" (not "All fixed")
        go(cdp, base, "/scans/5", "document.querySelectorAll('.area-card').length === 3")
        assert cdp.eval("document.querySelector('.since').classList.contains('ok')") is False
        assert cdp.eval(SINCE) == "Since scan #4: nothing could be compared. See the details"
        boxes5 = area_boxes(cdp)
        assert boxes5[0]["value"] == "Not checked" and boxes5[0]["warn"] is True and "The check failed." in boxes5[0]["note"]
        assert boxes5[1]["value"] == "No problems found" and boxes5[1]["ok"] is False
        assert boxes5[2]["value"] == "Nothing to check" and boxes5[2]["neutral"] is True


@pytest.mark.integration
def test_browser_start_here_passwords_more_menu_and_v1_blue_cards():
    """Tests Start here password double-click, More menu keyboard/actions, Projects cards, and v1 blue look."""
    from devguard import db

    def seed(conn):
        db.add_project(conn, "/srv/shop-api", "shop-api")
        db.add_project(conn, "/srv/payments", "payments")
        assert seed_recorded(conn, "/srv/shop-api") == 1
        s2 = seed_recorded(conn, "/srv/shop-api")
        conn.execute("DELETE FROM findings WHERE scan_id=? AND category='dependency'", (s2,))
        db.update_scanner_run(conn, s2, "trivy-dependency", findings_count=0)
        db.update_scan(conn, s2, risk_score=68)
        seed_recorded(conn, "/srv/payments", skip=("secret",))

    with open_app(seed, width=1280, height=800) as (cdp, base):
        # 1. Projects page: blue accent, Evaluation next to Compare, project cards with severity bars & amber incomplete card
        go(cdp, base, "/", "document.querySelectorAll('main > ul.projects .project.card').length === 2")
        for mode, blue in (("light", "rgb(47, 85, 212)"), ("dark", "rgb(125, 155, 255)")):
            cdp.eval(f"document.documentElement.dataset.theme = '{mode}'")
            assert cdp.eval("getComputedStyle(document.querySelector('.brand-mark')).backgroundColor") == blue
            assert cdp.eval("getComputedStyle(document.querySelector('nav a[aria-current=\"page\"]')).color") == blue
        # Evaluation is right next to Compare with the exact same weight and colour
        nav_info = cdp.eval("""(() => {
            const c = document.querySelector('nav a[data-nav="compare"]'), e = document.querySelector('nav a[data-nav="evaluation"]');
            return [e.previousElementSibling === c, getComputedStyle(c).color === getComputedStyle(e).color,
                    getComputedStyle(c).fontWeight === getComputedStyle(e).fontWeight,
                    Math.round(e.getBoundingClientRect().left - c.getBoundingClientRect().right) < 16];
        })()""")
        assert nav_info == [True, True, True, True]
        assert cdp.eval("document.querySelectorAll('main > ul.projects .project.card svg.bar-small').length") == 2
        assert cdp.eval("[...document.querySelectorAll('main > ul.projects .project.card')].find(p => p.textContent.includes('payments')).classList.contains('warn')") is True

        # 2. Scan #2: .env.example is now the "Start here" card; test password guidance & double-click inside Start here
        go(cdp, base, "/scans/2", f"{FIXES} === 4")
        start_text = cdp.eval("document.querySelector('.start-here').textContent")
        assert "Remove 2 possible passwords or keys from .env.example" in start_text
        assert "If they are real: remove them from the file and change them at the provider." in start_text
        assert "If they are only examples:" in start_text
        box = "(() => { const r = document.querySelector('.start-here').getBoundingClientRect(); return [Math.round(r.top + scrollY), Math.round(r.height)]; })()"
        x, y = cdp.eval("""(() => { const b = document.querySelector('.start-here .mark button');
            const r = b.getBoundingClientRect(); return [Math.round(r.left + r.width / 2), Math.round(r.top + r.height / 2)]; })()""")
        before_box = cdp.eval(box)
        for _ in range(2):
            cdp.call("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)
            cdp.call("Input.dispatchMouseEvent", type="mousePressed", x=x, y=y, button="left", clickCount=1)
            cdp.call("Input.dispatchMouseEvent", type="mouseReleased", x=x, y=y, button="left", clickCount=1)
        cdp.wait_for(f"{HEADLINE}.startsWith('3 things') && {ROW_UNDO}")
        time.sleep(0.4)
        assert cdp.eval(box) == before_box
        assert sum(status == "false_positive" for _, status, _ in stored(cdp, 2)) == 2

        # 3. More menu: keyboard ArrowDown opens & enters, Escape closes & restores focus, Compare & Delete work
        cdp.eval("document.querySelector('.menu summary').focus()")
        cdp.real_key("ArrowDown", "ArrowDown", 40)
        cdp.wait_for("document.querySelector('.menu').open === true")
        assert cdp.eval("document.activeElement?.textContent") == "Compare"
        cdp.real_key("Escape", "Escape", 27)
        cdp.wait_for("document.querySelector('.menu').open === false")
        assert cdp.eval("document.activeElement?.textContent") == "More"

        cdp.real_click(".menu summary", "More")
        cdp.wait_for("document.querySelector('.menu').open === true")
        cdp.real_click("h1")                                      # outside click closes More
        cdp.wait_for("document.querySelector('.menu').open === false")

        cdp.real_click(".menu summary", "More")
        cdp.real_click('.menu-list a[href^="#/compare"]', "Compare")
        cdp.wait_for("document.querySelector('h1')?.textContent === 'Compare scans'")

        go(cdp, base, "/scans/2", f"!!({HEADLINE})")
        cdp.eval("window.confirm = () => true")
        cdp.real_click(".menu summary", "More")
        cdp.real_click(".menu-list button.danger", "Delete")
        cdp.wait_for("document.querySelector('h1')?.textContent === 'History'")
        assert "#2" not in cdp.eval(APP_TEXT)

"""A read-only dashboard served on one random IPv4 loopback port."""
from __future__ import annotations

from base64 import b64encode
from contextlib import contextmanager
from datetime import datetime
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import secrets
import threading

from .core import UTC

TEMPLATE = Path(__file__).resolve().parent / "dashboard.html"
HELLO = {"mode": "connect"}


def encoded(data):
    """A JSON data block must not be able to end its containing HTML tag."""
    return (json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            .replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026"))


def page(data):
    base = TEMPLATE.read_text(encoding="utf-8")
    script = base.split('<script id="app">', 1)[1].split("</script>", 1)[0]
    digest = b64encode(sha256(script.encode()).digest()).decode()
    connect = "'self'" if data["mode"] == "connect" else "'none'"
    return (base.replace("__SCRIPT_HASH__", digest).replace("__CONNECT__", connect)
            .replace("__INITIAL_STATE__", encoded(data))).encode("utf-8")


def as_report(state):
    return {**state, "mode": "sample-report" if state["mode"] == "demo" else "report"}


def save_report(home, state):
    content = page(as_report(state))
    now = datetime.now(UTC)
    path = home / f"PassBait-{now:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}.html"
    with path.open("xb") as f:
        f.write(content)
    print(f"\nSaved a private snapshot at {path}\n")
    return path


class Handler(BaseHTTPRequestHandler):
    server_version = "PassBait"
    sys_version = ""

    def log_message(self, *args):
        pass  # Do not log request text or credentials.

    def send(self, code, content=b"", mime="text/plain; charset=utf-8", download=False):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "frame-ancestors 'none'; object-src 'none'; base-uri 'none'")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        if download:
            self.send_header("Content-Disposition", 'attachment; filename="PassBait-report.html"')
        self.end_headers()
        if content:
            self.wfile.write(content)

    def do_GET(self):
        server = self.server
        host = f"127.0.0.1:{server.server_port}"
        if (self.headers.get_all("Host", []) != [host] or
                self.headers.get("Origin", "http://" + host) != "http://" + host or
                self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin")):
            return self.send(403)
        if self.path == "/":
            return self.send(200, server.html, "text/html; charset=utf-8")
        if self.path == "/favicon.ico":
            return self.send(204)
        if self.path not in ("/api/state", "/api/report"):
            return self.send(404)
        auth = self.headers.get("Authorization", "")
        if not auth.isascii() or not secrets.compare_digest(auth, "Bearer " + server.key):
            return self.send(401)
        current = server.current
        if self.path == "/api/state":
            return self.send(200, current, "application/json")
        return self.send(200, page(as_report(json.loads(current))), "text/html; charset=utf-8", True)

    def send_error(self, code, *args, **kwargs):
        self.send(code)


class LocalServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, initial):
        self.key = secrets.token_urlsafe(32)
        self.html = page(HELLO)
        self.slots = threading.BoundedSemaphore(10)
        self.publish(initial)
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def url(self):
        # Fragments never travel in the HTTP request. The page consumes this once.
        return f"http://127.0.0.1:{self.server_port}/#{self.key}"

    def publish(self, state):
        self.current = encoded(state).encode("ascii")

    def process_request(self, request, addr):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        request.settimeout(4)
        try:
            super().process_request(request, addr)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, addr):
        try:
            super().process_request_thread(request, addr)
        finally:
            self.slots.release()

    def handle_error(self, request, addr):
        pass  # A disconnected browser should not stop the sensor.


@contextmanager
def serve(initial):
    with LocalServer(initial) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server
        finally:
            server.shutdown()
            worker.join(timeout=3)

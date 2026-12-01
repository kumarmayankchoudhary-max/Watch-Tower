"""Local web server: the dashboard in public/ plus the JSON API (127.0.0.1 only, standard library)."""
from __future__ import annotations

import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

from . import api

PUBLIC = Path(__file__).resolve().parent.parent / "public"

# Log lines are attacker-controlled text, so the page is locked down: only its own files may run
# or load. vercel.json repeats this value for the hosted copy (a test keeps the two identical).
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

MIME = {
    ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain; charset=utf-8",
    ".png": "image/png", ".ico": "image/x-icon",
}
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


def make_handler(log_dir):
    class Handler(BaseHTTPRequestHandler):
        server_version = "SentinelLite"
        sys_version = ""

        def end_headers(self):
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            super().end_headers()

        def _send(self, code, ctype, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _host_allowed(self):
            # A web page on another site can point its own hostname at 127.0.0.1 ("DNS rebinding")
            # to talk to this server. Browsers still send that hostname, so refuse it.
            host = self.headers.get("Host", "")
            if not (host.rsplit(":", 1)[0] in ALLOWED_HOSTS):
                self.close_connection = True
                self._send(403, "text/plain; charset=utf-8", b"Forbidden host")
                return False
            return True

        def _static(self, path):
            rel = unquote(path).lstrip("/") or "index.html"
            try:
                target = (PUBLIC / rel).resolve()
            except (ValueError, OSError):
                return self._send(404, "text/plain; charset=utf-8", b"Not found")
            if target != PUBLIC and PUBLIC not in target.parents:
                return self._send(404, "text/plain; charset=utf-8", b"Not found")
            if target.is_dir():
                target = target / "index.html"
            if not target.is_file():
                return self._send(404, "text/plain; charset=utf-8", b"Not found")
            self._send(200, MIME.get(target.suffix.lower(), "application/octet-stream"), target.read_bytes())

        def do_GET(self):
            if not self._host_allowed():
                return
            path = urlsplit(self.path).path
            if path.startswith("/api/"):
                return api.respond(self, "GET", log_dir)
            self._static(path)

        def do_POST(self):
            if not self._host_allowed():
                return
            if urlsplit(self.path).path.startswith("/api/"):
                return api.respond(self, "POST", log_dir)
            self.close_connection = True
            self._send(405, "text/plain; charset=utf-8", b"Method not allowed")

        def log_message(self, fmt, *args):
            pass  # keep the terminal quiet

    return Handler


def make_server(log_dir, port=8000):
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(log_dir))


def serve(log_dir, port=8000, open_browser=True):
    server = make_server(log_dir, port)
    url = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"Dashboard running at {url}  (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()

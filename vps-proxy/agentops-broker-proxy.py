#!/usr/bin/env python3
import http.server
import os
import re
import socketserver
import ssl
import urllib.error
import urllib.request
from pathlib import Path

SOCK_PATH = "/run/agentops-broker/proxy.sock"
CONF_DIR = Path("/etc/agentops-broker")
ALLOWED_HEADERS = {
    "x-operation",
    "x-target",
    "x-ttl",
    "x-repository",
    "x-topic",
    "x-head",
    "x-old",
    "x-workflow-branch",
    "x-workflow-head",
    "content-type",
}
MAX_BODY = 25 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        raise urllib.error.URLError("unexpected redirect")


# Reuse a single SSLContext and OpenerDirector instead of reloading system CA
# bundles on every request (which previously grew RSS past 500 MB).
SSL_CONTEXT = ssl.create_default_context()
OPENER = urllib.request.build_opener(
    NoRedirect,
    urllib.request.HTTPSHandler(context=SSL_CONTEXT),
)


class ProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes):
        self.close_connection = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        if self.path != "/v1/token":
            self._send(404, b"{}")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, b"{}")
            return
        if length < 0 or length > MAX_BODY:
            self._send(413, b"{}")
            return
        payload = self.rfile.read(length) if length else b""

        url = (CONF_DIR / "url").read_text(encoding="utf-8").strip()
        if not re.fullmatch(r"https://agentops-builder\.[\w-]+\.workers\.dev/v1/token", url):
            self._send(500, b'{"error":"invalid_endpoint"}')
            return
        device = (CONF_DIR / "device").read_text(encoding="utf-8").strip()

        fwd_headers = {
            "user-agent": "AgentOps-Builder/1.0",
            "authorization": f"Bearer {device}",
        }
        for k, v in self.headers.items():
            low = k.lower()
            if low in ALLOWED_HEADERS:
                if low in fwd_headers:
                    self._send(400, b'{"error":"duplicate_header"}')
                    return
                fwd_headers[low] = v

        req = urllib.request.Request(url, data=payload, headers=fwd_headers, method="POST")
        try:
            with OPENER.open(req, timeout=35) as r:
                self._send(r.status, r.read())
        except urllib.error.HTTPError as e:
            self._send(e.code, e.read() or b"{}")
        except OSError:
            self._send(503, b'{"error":"broker_unavailable"}')


class ThreadingUnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)
    srv = ThreadingUnixHTTPServer(SOCK_PATH, ProxyHandler)
    os.chmod(SOCK_PATH, 0o660)
    srv.serve_forever()


if __name__ == "__main__":
    main()

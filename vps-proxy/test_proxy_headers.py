"""Header parity and forwarding tests for vps-proxy/agentops-broker-proxy.py."""

from __future__ import annotations

import ast
import http.client
import importlib.util
import io
import json
import os
import re
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY_PATH = REPO_ROOT / "vps-proxy" / "agentops-broker-proxy.py"
CLIENT_PATH = REPO_ROOT / "client"
WORKER_PATH = REPO_ROOT / "index.mjs"
UNIT_PATH = REPO_ROOT / "vps-proxy" / "agentops-broker-proxy.service"

# Headers injected exclusively by the proxy itself; callers must never pass them through.
PROXY_MANAGED_HEADERS = {"authorization", "user-agent"}


def load_proxy_module():
    spec = importlib.util.spec_from_file_location("agentops_broker_proxy", PROXY_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def extract_client_request_headers(source: str) -> set[str]:
    """Extract every HTTP header key constructed in `client` for Broker requests."""
    tree = ast.parse(source)
    headers: set[str] = set()

    def record_key(node: ast.AST) -> None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value.strip()
            if val.lower().startswith("x-") or val.lower() in {"content-type", "authorization", "user-agent"}:
                headers.add(val.lower())

    for node in ast.walk(tree):
        # Dict literals: {'X-Operation': ..., 'X-Target': ..., 'Content-Type': ...}
        if isinstance(node, ast.Dict):
            for k in node.keys:
                if k is not None:
                    record_key(k)
        # Subscript assignments: hdrs['X-TTL'] = ..., hdrs['X-Workflow-Branch'] = ...
        elif isinstance(node, ast.Subscript):
            record_key(node.slice)
    return headers


def extract_worker_x_headers(source: str) -> set[str]:
    """Extract every custom X-* header read by `index.mjs`."""
    return {
        m.group(1).lower()
        for m in re.finditer(r"""headers\.get\(\s*['"](X-[A-Za-z0-9-]+)['"]\s*\)""", source, re.I)
    }


class ProxyHeaderParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.proxy = load_proxy_module()
        cls.allowed = {h.lower() for h in cls.proxy.ALLOWED_HEADERS}

    def test_every_client_header_is_allowed(self) -> None:
        client_headers = extract_client_request_headers(CLIENT_PATH.read_text(encoding="utf-8"))
        # Sanity check: parser must find the known headers including x-target and x-ttl.
        self.assertIn("x-operation", client_headers)
        self.assertIn("x-target", client_headers)
        self.assertIn("x-ttl", client_headers)
        self.assertIn("x-repository", client_headers)
        self.assertIn("content-type", client_headers)

        required_forwarded = client_headers - PROXY_MANAGED_HEADERS
        missing = sorted(required_forwarded - self.allowed)
        self.assertEqual(missing, [], f"Proxy ALLOWED_HEADERS is missing client headers: {missing}")

    def test_every_worker_x_header_is_allowed(self) -> None:
        worker_headers = extract_worker_x_headers(WORKER_PATH.read_text(encoding="utf-8"))
        self.assertIn("x-operation", worker_headers)
        self.assertIn("x-target", worker_headers)
        self.assertIn("x-ttl", worker_headers)

        missing = sorted(worker_headers - self.allowed)
        self.assertEqual(missing, [], f"Proxy ALLOWED_HEADERS is missing worker X-* headers: {missing}")

    def test_proxy_managed_headers_never_in_allowlist(self) -> None:
        overlap = sorted(PROXY_MANAGED_HEADERS & self.allowed)
        self.assertEqual(overlap, [], f"Proxy must never allow caller-supplied {overlap}")

    def test_systemd_unit_matches_script_and_socket(self) -> None:
        unit = UNIT_PATH.read_text(encoding="utf-8")
        self.assertIn("ExecStart=/usr/bin/python3 /usr/local/libexec/agentops-broker-proxy.py", unit)
        self.assertIn("RuntimeDirectory=agentops-broker", unit)
        self.assertIn("ReadOnlyPaths=/etc/agentops-broker", unit)
        self.assertIn("NoNewPrivileges=yes", unit)

    def test_unix_socket_forwards_allowed_headers_and_strips_disallowed(self) -> None:
        captured: dict[str, object] = {}

        class FakeResponse:
            status = 200

            def read(self) -> bytes:
                return json.dumps({"scope": "readonly-session", "ok": True}).encode("utf-8")

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                captured["url"] = req.full_url
                captured["method"] = req.get_method()
                captured["headers"] = {k.lower(): v for k, v in req.header_items()}
                captured["timeout"] = timeout
                return FakeResponse()

        with tempfile.TemporaryDirectory() as tmpdir:
            conf = Path(tmpdir) / "conf"
            conf.mkdir()
            (conf / "url").write_text("https://agentops-builder.example-unit.workers.dev/v1/token\n", encoding="utf-8")
            (conf / "device").write_text("0" * 64 + "\n", encoding="utf-8")
            sock_path = os.path.join(tmpdir, "proxy.sock")

            with (
                mock.patch.object(self.proxy, "CONF_DIR", conf),
                mock.patch.object(self.proxy, "OPENER", FakeOpener()),
                mock.patch.object(self.proxy.urllib.request, "build_opener") as build_opener,
            ):
                srv = self.proxy.ThreadingUnixHTTPServer(sock_path, self.proxy.ProxyHandler)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    class UnixHTTP(http.client.HTTPConnection):
                        def connect(self):
                            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            self.sock.settimeout(5)
                            self.sock.connect(sock_path)

                    conn = UnixHTTP("localhost", timeout=5)
                    conn.request(
                        "POST",
                        "/v1/token",
                        body=b"",
                        headers={
                            "X-Operation": "readonly-session",
                            "X-Target": "qsl-strategy-switch-console",
                            "X-TTL": "120",
                            "Authorization": "Bearer caller-spoofed-token",
                            "X-Evil-Header": "drop-me",
                        },
                    )
                    resp = conn.getresponse()
                    body = resp.read()
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()

        self.assertEqual(resp.status, 200)
        # A new opener per request reloads the CA bundle each time and leaks memory.
        build_opener.assert_not_called()
        self.assertEqual(resp.getheader("Connection"), "close")
        self.assertEqual(json.loads(body), {"scope": "readonly-session", "ok": True})
        fwd = captured["headers"]
        assert isinstance(fwd, dict)
        self.assertEqual(fwd.get("x-operation"), "readonly-session")
        self.assertEqual(fwd.get("x-target"), "qsl-strategy-switch-console")
        self.assertEqual(fwd.get("x-ttl"), "120")
        self.assertEqual(fwd.get("user-agent"), "AgentOps-Builder/1.0")
        self.assertEqual(fwd.get("authorization"), f"Bearer {'0' * 64}")
        self.assertNotIn("x-evil-header", fwd)

    def test_duplicate_case_variant_headers_rejected_and_keys_normalized(self) -> None:
        called = {"count": 0}

        class FailIfCalledOpener:
            def open(self, req, timeout=None):
                called["count"] += 1
                raise AssertionError("upstream must not be called for duplicate headers")

        with tempfile.TemporaryDirectory() as tmpdir:
            conf = Path(tmpdir) / "conf"
            conf.mkdir()
            (conf / "url").write_text("https://agentops-builder.example-unit.workers.dev/v1/token\n", encoding="utf-8")
            (conf / "device").write_text("0" * 64 + "\n", encoding="utf-8")
            sock_path = os.path.join(tmpdir, "proxy.sock")

            with (
                mock.patch.object(self.proxy, "CONF_DIR", conf),
                mock.patch.object(self.proxy, "OPENER", FailIfCalledOpener()),
            ):
                srv = self.proxy.ThreadingUnixHTTPServer(sock_path, self.proxy.ProxyHandler)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    raw_req = (
                        b"POST /v1/token HTTP/1.1\r\n"
                        b"Host: localhost\r\n"
                        b"Content-Length: 0\r\n"
                        b"X-Operation: read\r\n"
                        b"x-operation: push\r\n"
                        b"X-Repository: example/app\r\n"
                        b"\r\n"
                    )
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                        s.settimeout(5)
                        s.connect(sock_path)
                        s.sendall(raw_req)
                        chunks = []
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            chunks.append(chunk)
                    raw_resp = b"".join(chunks)
                finally:
                    srv.shutdown()
                    srv.server_close()

        self.assertEqual(called["count"], 0)
        head, _, body = raw_resp.partition(b"\r\n\r\n")
        self.assertIn(b"400", head.splitlines()[0])
        self.assertEqual(json.loads(body), {"error": "duplicate_header"})

    def test_forwarded_header_dict_uses_lowercase_keys(self) -> None:
        captured_headers: list[dict[str, str]] = []
        real_request = self.proxy.urllib.request.Request

        def spy_request(url, data=None, headers=None, method=None):
            captured_headers.append(dict(headers or {}))
            return real_request(url, data=data, headers=headers or {}, method=method)

        class FakeResponse:
            status = 200

            def read(self) -> bytes:
                return b'{"ok":true}'

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                return FakeResponse()

        with tempfile.TemporaryDirectory() as tmpdir:
            conf = Path(tmpdir) / "conf"
            conf.mkdir()
            (conf / "url").write_text("https://agentops-builder.example-unit.workers.dev/v1/token\n", encoding="utf-8")
            (conf / "device").write_text("0" * 64 + "\n", encoding="utf-8")
            sock_path = os.path.join(tmpdir, "proxy.sock")

            with (
                mock.patch.object(self.proxy, "CONF_DIR", conf),
                mock.patch.object(self.proxy, "OPENER", FakeOpener()),
                mock.patch.object(self.proxy.urllib.request, "Request", side_effect=spy_request),
            ):
                srv = self.proxy.ThreadingUnixHTTPServer(sock_path, self.proxy.ProxyHandler)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    class UnixHTTP(http.client.HTTPConnection):
                        def connect(self):
                            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            self.sock.settimeout(5)
                            self.sock.connect(sock_path)

                    conn = UnixHTTP("localhost", timeout=5)
                    conn.request("POST", "/v1/token", body=b"", headers={"X-Operation": "read", "X-Repository": "example/app"})
                    resp = conn.getresponse()
                    resp.read()
                    conn.close()
                finally:
                    srv.shutdown()
                    srv.server_close()

        self.assertEqual(resp.status, 200)
        self.assertEqual(len(captured_headers), 1)
        self.assertTrue(all(k == k.lower() for k in captured_headers[0]))
        self.assertEqual(captured_headers[0]["x-operation"], "read")
        self.assertEqual(captured_headers[0]["x-repository"], "example/app")


if __name__ == "__main__":
    unittest.main()

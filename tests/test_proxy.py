#!/usr/bin/env python3
"""
End-to-end tests for proxy.py.

Spins up:
  - A mock "Anthropic" upstream on a random port
  - The proxy itself on a random port, pointing at the mock

Then exercises every contract:
  - CORS preflight allow/deny
  - /healthz
  - /v1/messages happy path
  - x-api-key client-stripping (mock asserts client key never arrives)
  - Server-side key injection (mock asserts proxy key is present)
  - Authorization Bearer token enforcement
  - Origin allowlist enforcement
  - Payload size cap
  - 404 routes
  - Upstream HTTP error pass-through
  - Upstream network failure → 502

Run:
    python3 -m unittest tests.test_proxy -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

# Make proxy.py importable when tests/ sits beside it.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


# ──────────────────────────────────────────────────────────────────────
# MOCK ANTHROPIC UPSTREAM
# ──────────────────────────────────────────────────────────────────────

class MockAnthropic:
    """Captures the headers + body received and replies with a canned response."""

    def __init__(self) -> None:
        self.captured = []      # list of dicts: {headers, body, path}
        self.next_status = 200
        self.next_body = b'{"id":"msg_x","content":[{"type":"text","text":"hello"}]}'
        self.next_ctype = "application/json"
        self.server: Optional[ThreadingHTTPServer] = None
        self.port: int = 0
        self.thread: Optional[threading.Thread] = None

    def start(self) -> str:
        captured = self.captured
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a, **k): pass
            def do_POST(self):     # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                captured.append({
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body":    body,
                    "path":    self.path,
                })
                self.send_response(outer.next_status)
                self.send_header("Content-Type", outer.next_ctype)
                self.send_header("Content-Length", str(len(outer.next_body)))
                self.end_headers()
                self.wfile.write(outer.next_body)

        # bind to random free port
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server = srv
        self.port = srv.server_address[1]
        self.thread = threading.Thread(target=srv.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()


# ──────────────────────────────────────────────────────────────────────
# PROXY HARNESS
# ──────────────────────────────────────────────────────────────────────

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def load_proxy(env_overrides: dict):
    """Reload proxy module so module-level config picks up the given env."""
    # Clean & set env
    keys = [
        "ANTHROPIC_API_KEY","ANTHROPIC_BASE_URL",
        "JARVIS_PROXY_HOST","JARVIS_PROXY_PORT",
        "JARVIS_PROXY_CERT","JARVIS_PROXY_KEY",
        "JARVIS_ALLOWED_ORIGINS","JARVIS_AUTH_TOKEN",
        "JARVIS_MAX_BODY_BYTES","JARVIS_UPSTREAM_TIMEOUT",
    ]
    for k in keys: os.environ.pop(k, None)
    for k, v in env_overrides.items(): os.environ[k] = str(v)

    # Force re-import so module-level config picks up the new env
    if "proxy" in sys.modules: del sys.modules["proxy"]
    import proxy   # noqa: WPS433
    return proxy


def start_proxy(env_overrides: dict) -> "proxy_module_handle":
    """Reload proxy module with given env, start server in a thread."""
    proxy = load_proxy(env_overrides)

    # Start without TLS — bypasses cert requirement for tests
    srv = ThreadingHTTPServer((proxy.PROXY_HOST, proxy.PROXY_PORT), proxy.ProxyHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    class Handle:
        def __init__(self):
            self.proxy = proxy
            self.server = srv
            self.thread = t
            self.url = f"http://{proxy.PROXY_HOST}:{proxy.PROXY_PORT}"
        def stop(self):
            self.server.shutdown()
            self.server.server_close()
    return Handle()


def http_request(method: str, url: str, *, headers: Optional[dict] = None,
                 body: Optional[bytes] = None, timeout: float = 5.0):
    req = urllib.request.Request(url=url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, e.read(), {k.lower(): v for k, v in (e.headers or {}).items()}


# ──────────────────────────────────────────────────────────────────────
# TESTS
# ──────────────────────────────────────────────────────────────────────

class ProxyTestCase(unittest.TestCase):
    def setUp(self):
        self.mock = MockAnthropic()
        self.mock_url = self.mock.start()
        self.port = free_port()
        self.proxy_url = f"http://127.0.0.1:{self.port}"
        self.handle = None

    def tearDown(self):
        if self.handle:
            self.handle.stop()
        self.mock.stop()

    def boot(self, **extra):
        env = {
            "ANTHROPIC_API_KEY":      "sk-ant-server-key-xyz",
            "ANTHROPIC_BASE_URL":     self.mock_url,
            "JARVIS_PROXY_HOST":      "127.0.0.1",
            "JARVIS_PROXY_PORT":      str(self.port),
            "JARVIS_ALLOWED_ORIGINS": "https://jarvis.vercel.app",
        }
        env.update(extra)
        self.handle = start_proxy(env)
        # Give the bind a beat
        time.sleep(0.05)

    # ── /healthz ─────────────────────────────────────────────
    def test_healthz_returns_200(self):
        self.boot()
        status, body, _ = http_request("GET", self.proxy_url + "/healthz")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["status"], "ok")
        self.assertIn("uptime_seconds", data)
        self.assertEqual(data["version"], self.handle.proxy.PROXY_VERSION)

    # ── CORS preflight ───────────────────────────────────────
    def test_cors_preflight_allows_listed_origin(self):
        self.boot()
        status, _, headers = http_request(
            "OPTIONS", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Access-Control-Request-Method": "POST"})
        self.assertEqual(status, 204)
        self.assertEqual(headers["access-control-allow-origin"], "https://jarvis.vercel.app")
        self.assertIn("POST", headers["access-control-allow-methods"])
        self.assertIn("anthropic-version", headers["access-control-allow-headers"].lower())

    def test_cors_preflight_rejects_unlisted_origin(self):
        self.boot()
        status, body, _ = http_request(
            "OPTIONS", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://evil.example.com"})
        self.assertEqual(status, 403)
        self.assertIn(b"forbidden_origin", body)

    def test_cors_wildcard_when_unconfigured(self):
        self.boot(JARVIS_ALLOWED_ORIGINS="*")
        status, _, headers = http_request(
            "OPTIONS", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://anything.example"})
        self.assertEqual(status, 204)
        self.assertEqual(headers["access-control-allow-origin"], "https://anything.example")

    # ── /v1/messages happy path ──────────────────────────────
    def test_v1_messages_forwards_and_returns_response(self):
        self.boot()
        body = json.dumps({"model": "claude-x", "messages": []}).encode()
        status, resp, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=body)
        self.assertEqual(status, 200)
        data = json.loads(resp)
        self.assertEqual(data["content"][0]["text"], "hello")
        # Verify upstream saw exactly one call
        self.assertEqual(len(self.mock.captured), 1)
        self.assertEqual(self.mock.captured[0]["path"], "/v1/messages")

    # ── x-api-key MUST be stripped from client, server key MUST be injected ──
    def test_client_x_api_key_is_stripped_and_server_key_is_injected(self):
        self.boot()
        body = json.dumps({"foo": 1}).encode()
        http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json",
                     "x-api-key": "sk-ant-CLIENT-KEY-DO-NOT-USE"},
            body=body)
        upstream_hdrs = self.mock.captured[0]["headers"]
        self.assertIn("x-api-key", upstream_hdrs)
        self.assertEqual(upstream_hdrs["x-api-key"], "sk-ant-server-key-xyz")
        self.assertNotEqual(upstream_hdrs["x-api-key"], "sk-ant-CLIENT-KEY-DO-NOT-USE")

    def test_anthropic_version_defaulted(self):
        self.boot()
        http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=b'{"a":1}')
        upstream_hdrs = self.mock.captured[0]["headers"]
        self.assertEqual(upstream_hdrs["anthropic-version"], "2023-06-01")

    def test_anthropic_version_passthrough_when_client_sets_it(self):
        self.boot()
        http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json",
                     "anthropic-version": "2024-99-99"},
            body=b'{"a":1}')
        upstream_hdrs = self.mock.captured[0]["headers"]
        self.assertEqual(upstream_hdrs["anthropic-version"], "2024-99-99")

    # ── Auth token enforcement ───────────────────────────────
    def test_auth_token_required_when_set(self):
        self.boot(JARVIS_AUTH_TOKEN="topsecret-shhh")
        status, body, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=b'{"x":1}')
        self.assertEqual(status, 401)
        self.assertIn(b"unauthorized", body)

    def test_auth_token_accepted_when_correct(self):
        self.boot(JARVIS_AUTH_TOKEN="topsecret-shhh")
        status, _, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json",
                     "Authorization": "Bearer topsecret-shhh"},
            body=b'{"x":1}')
        self.assertEqual(status, 200)

    def test_auth_token_constant_time_compare_rejects_wrong(self):
        self.boot(JARVIS_AUTH_TOKEN="topsecret-shhh")
        status, _, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json",
                     "Authorization": "Bearer wrong-token-here"},
            body=b'{"x":1}')
        self.assertEqual(status, 401)

    # ── Origin enforcement on POST ───────────────────────────
    def test_origin_rejected_on_post(self):
        self.boot()
        status, _, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://evil.example",
                     "Content-Type": "application/json"},
            body=b'{"x":1}')
        self.assertEqual(status, 403)

    # ── Fail closed without a token: Origin must be explicitly allowlisted ──
    def test_no_origin_rejected_without_token(self):
        # curl / scripts send no Origin; without a token they must not reach
        # upstream with the server-side key.
        self.boot()
        status, body, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Content-Type": "application/json"},
            body=b'{"x":1}')
        self.assertEqual(status, 403)
        self.assertIn(b"forbidden_origin", body)
        self.assertEqual(self.mock.captured, [])

    def test_client_x_api_key_without_origin_does_not_reach_upstream(self):
        self.boot()
        status, _, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Content-Type": "application/json",
                     "x-api-key": "sk-ant-CLIENT-KEY-DO-NOT-USE"},
            body=b'{"x":1}')
        self.assertEqual(status, 403)
        self.assertEqual(self.mock.captured, [])

    def test_no_origin_allowed_with_valid_token(self):
        self.boot(JARVIS_AUTH_TOKEN="topsecret-shhh")
        status, _, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer topsecret-shhh"},
            body=b'{"x":1}')
        self.assertEqual(status, 200)
        self.assertEqual(len(self.mock.captured), 1)

    def test_wildcard_origins_without_token_rejects_post(self):
        self.boot(JARVIS_ALLOWED_ORIGINS="*")
        for headers in ({"Origin": "https://anything.example"}, {"Origin": "*"}, {}):
            status, _, _ = http_request(
                "POST", self.proxy_url + "/v1/messages",
                headers={"Content-Type": "application/json", **headers},
                body=b'{"x":1}')
            self.assertEqual(status, 403, headers)
        self.assertEqual(self.mock.captured, [])

    def test_wildcard_origins_with_token_allows_post(self):
        self.boot(JARVIS_ALLOWED_ORIGINS="*", JARVIS_AUTH_TOKEN="topsecret-shhh")
        status, _, headers = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://anything.example",
                     "Content-Type": "application/json",
                     "Authorization": "Bearer topsecret-shhh"},
            body=b'{"x":1}')
        self.assertEqual(status, 200)
        self.assertEqual(headers["access-control-allow-origin"], "https://anything.example")

    # ── Payload size cap ─────────────────────────────────────
    def test_payload_too_large_is_413(self):
        self.boot(JARVIS_MAX_BODY_BYTES="100")
        big = ("x" * 500).encode()
        body = json.dumps({"payload": big.decode()}).encode()
        status, resp, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=body)
        self.assertEqual(status, 413)
        self.assertIn(b"payload_too_large", resp)

    # ── Bad JSON body ────────────────────────────────────────
    def test_invalid_json_returns_400(self):
        self.boot()
        status, resp, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=b"this is not json")
        self.assertEqual(status, 400)
        self.assertIn(b"valid JSON", resp)

    # ── 404 unknown route ────────────────────────────────────
    def test_unknown_route_returns_404(self):
        self.boot()
        status, _, _ = http_request("GET", self.proxy_url + "/not-a-route")
        self.assertEqual(status, 404)

    def test_unknown_post_route_returns_404(self):
        self.boot()
        status, _, _ = http_request(
            "POST", self.proxy_url + "/admin/keys",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=b'{"x":1}')
        self.assertEqual(status, 404)

    # ── Upstream HTTP error pass-through ─────────────────────
    def test_upstream_error_passed_through(self):
        self.boot()
        self.mock.next_status = 429
        self.mock.next_body = b'{"error":{"type":"rate_limit","message":"slow down"}}'
        status, resp, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=b'{"x":1}')
        self.assertEqual(status, 429)
        self.assertIn(b"rate_limit", resp)

    # ── Upstream offline → 502 ───────────────────────────────
    def test_upstream_unreachable_returns_502(self):
        # Boot pointing at a dead port so urlopen fails with URLError
        dead_url = f"http://127.0.0.1:{free_port()}"
        self.boot(ANTHROPIC_BASE_URL=dead_url)
        status, resp, _ = http_request(
            "POST", self.proxy_url + "/v1/messages",
            headers={"Origin": "https://jarvis.vercel.app",
                     "Content-Type": "application/json"},
            body=b'{"x":1}')
        self.assertEqual(status, 502)
        self.assertIn(b"upstream_unavailable", resp)

    # ── Constant-time eq ─────────────────────────────────────
    def test_constant_time_eq(self):
        # Import direct (re-uses last loaded module if present, otherwise loads fresh)
        if "proxy" in sys.modules:
            mod = sys.modules["proxy"]
        else:
            import proxy as mod   # noqa
        self.assertTrue(mod._ct_eq("abc", "abc"))
        self.assertFalse(mod._ct_eq("abc", "abd"))
        self.assertFalse(mod._ct_eq("abc", "abcd"))
        self.assertFalse(mod._ct_eq("", "a"))


class PreflightTestCase(unittest.TestCase):
    BASE_ENV = {"ANTHROPIC_API_KEY": "sk-ant-server-key-xyz"}

    def preflight(self, **extra):
        mod = load_proxy({**self.BASE_ENV, **extra})
        with contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                mod.preflight_checks()
                code = 0
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def test_refuses_wildcard_without_token_on_public_host(self):
        for host in ("0.0.0.0", "192.168.1.20"):
            code, out = self.preflight(JARVIS_PROXY_HOST=host, JARVIS_ALLOWED_ORIGINS="*")
            self.assertEqual(code, 2, host)
            self.assertIn("open relay", out)

    def test_refuses_default_config_without_token(self):
        # Defaults are host 0.0.0.0 and origins '*'.
        code, out = self.preflight()
        self.assertEqual(code, 2)
        self.assertIn("open relay", out)

    def test_allows_wildcard_with_token(self):
        code, _ = self.preflight(JARVIS_ALLOWED_ORIGINS="*", JARVIS_AUTH_TOKEN="t")
        self.assertEqual(code, 0)

    def test_allows_wildcard_on_loopback(self):
        code, _ = self.preflight(JARVIS_PROXY_HOST="127.0.0.1", JARVIS_ALLOWED_ORIGINS="*")
        self.assertEqual(code, 0)

    def test_allows_explicit_origins_without_token(self):
        code, _ = self.preflight(JARVIS_ALLOWED_ORIGINS="https://jarvis.vercel.app")
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)

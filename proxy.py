#!/usr/bin/env python3
"""
com.claw.jarvis.proxy — Anthropic API Proxy
============================================

Lightweight HTTPS proxy for the JARVIS HUD. Holds the Anthropic API key
server-side so the browser never sees it. Stdlib only. Threaded.

ROUTES
------
  OPTIONS *                     CORS preflight
  GET     /healthz              JSON status (uptime, request count, errors)
  POST    /v1/messages          forwards to Anthropic with server-side key
  *       *                     404

SECURITY
--------
- Server-side ANTHROPIC_API_KEY (env). Client x-api-key is stripped on every
  request, never trusted, never forwarded.
- Optional shared-secret bearer token (JARVIS_AUTH_TOKEN). If set, requests
  without matching `Authorization: Bearer <token>` are rejected 401.
- CORS allowlist (JARVIS_ALLOWED_ORIGINS, comma-separated).
  Without JARVIS_AUTH_TOKEN, POST /v1/messages requires an Origin that is
  explicitly allowlisted ('*' and a missing Origin are rejected), and the
  proxy refuses to start with '*' on a non-loopback host.
- Payload cap (default 10 MiB) — prevents memory blow-up.
- Request logs to stdout as JSON-per-line. Bodies are NEVER logged.

ENV
---
  ANTHROPIC_API_KEY        required — your sk-ant-... key
  ANTHROPIC_BASE_URL       default https://api.anthropic.com
  JARVIS_PROXY_HOST        default 0.0.0.0
  JARVIS_PROXY_PORT        default 8443
  JARVIS_PROXY_CERT        TLS cert (PEM). If unset → HTTP, with warning.
  JARVIS_PROXY_KEY         TLS private key (PEM)
  JARVIS_ALLOWED_ORIGINS   comma list, e.g. https://jarvis.vercel.app,http://localhost:3000
  JARVIS_AUTH_TOKEN        optional shared secret; if set, required
  JARVIS_MAX_BODY_BYTES    default 10485760 (10 MiB)
  JARVIS_UPSTREAM_TIMEOUT  default 120 (seconds)

EXIT CODES
----------
  0   clean shutdown
  1   bound port — but received SIGTERM (treated as clean below)
  2   bad configuration
  3   bind / TLS failure
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional, Tuple

# ──────────────────────────────────────────────────────────────────────
# CONFIGURATION
# ──────────────────────────────────────────────────────────────────────

def env(name: str, default: Optional[str] = None) -> Optional[str]:
    v = os.environ.get(name)
    return v if v not in (None, "") else default

ANTHROPIC_BASE_URL   = (env("ANTHROPIC_BASE_URL", "https://api.anthropic.com") or "").rstrip("/")
ANTHROPIC_API_KEY    = env("ANTHROPIC_API_KEY")
PROXY_HOST           = env("JARVIS_PROXY_HOST", "0.0.0.0")
PROXY_PORT           = int(env("JARVIS_PROXY_PORT", "8443"))
TLS_CERT             = env("JARVIS_PROXY_CERT")
TLS_KEY              = env("JARVIS_PROXY_KEY")
ALLOWED_ORIGINS_RAW  = env("JARVIS_ALLOWED_ORIGINS", "*") or "*"
ALLOWED_ORIGINS      = [o.strip() for o in ALLOWED_ORIGINS_RAW.split(",") if o.strip()]
AUTH_TOKEN           = env("JARVIS_AUTH_TOKEN")
MAX_BODY_BYTES       = int(env("JARVIS_MAX_BODY_BYTES", "10485760"))
UPSTREAM_TIMEOUT     = float(env("JARVIS_UPSTREAM_TIMEOUT", "120"))

# Versions / constants
PROXY_VERSION        = "1.0.0"
ANTHROPIC_VERSION    = "2023-06-01"
ALLOWED_METHODS      = "POST, OPTIONS, GET"
ALLOWED_HEADERS_LIST = [
    "content-type",
    "authorization",
    "anthropic-version",
    "anthropic-dangerous-direct-browser-access",
    "anthropic-beta",
    "x-jarvis-client",
]
ALLOWED_HEADERS      = ", ".join(ALLOWED_HEADERS_LIST)

# Headers we will NEVER copy from the client request to the upstream.
# x-api-key is critical — client must not be able to override.
HOP_BY_HOP = frozenset([
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade",
    "host", "content-length",
])
CLIENT_FORBIDDEN_HEADERS = frozenset([
    "x-api-key",            # we inject our own
    "authorization",        # client auth is checked separately; not forwarded
    "cookie",
    "origin", "referer",
    "x-forwarded-for", "x-forwarded-host", "x-real-ip",
])

# ──────────────────────────────────────────────────────────────────────
# STATE
# ──────────────────────────────────────────────────────────────────────

class Stats:
    __slots__ = ("started_at", "requests", "ok", "errors", "_lock")
    def __init__(self) -> None:
        self.started_at = time.time()
        self.requests = 0
        self.ok = 0
        self.errors = 0
        self._lock = threading.Lock()
    def bump(self, ok: bool) -> None:
        with self._lock:
            self.requests += 1
            if ok: self.ok += 1
            else:  self.errors += 1
    def snapshot(self) -> dict:
        return {
            "uptime_seconds": round(time.time() - self.started_at, 3),
            "requests_total": self.requests,
            "requests_ok":    self.ok,
            "requests_error": self.errors,
            "version":        PROXY_VERSION,
            "anthropic_base": ANTHROPIC_BASE_URL,
            "tls":            bool(TLS_CERT and TLS_KEY),
        }

STATS = Stats()

# ──────────────────────────────────────────────────────────────────────
# LOGGING — structured JSON-per-line to stdout. Bodies never logged.
# ──────────────────────────────────────────────────────────────────────

_log_lock = threading.Lock()

def log_event(event: str, **fields) -> None:
    rec = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "event": event,
    }
    rec.update(fields)
    line = json.dumps(rec, separators=(",", ":"), default=str)
    with _log_lock:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

# ──────────────────────────────────────────────────────────────────────
# CORS HELPERS
# ──────────────────────────────────────────────────────────────────────

def resolve_origin(request_origin: Optional[str]) -> Optional[str]:
    """Return the Access-Control-Allow-Origin value, or None if disallowed."""
    if not ALLOWED_ORIGINS:
        return None
    if "*" in ALLOWED_ORIGINS:
        # Browsers reject "*" with credentials, but we don't use credentials.
        # Still: if origin sent, echo it back (more compatible). Otherwise '*'.
        return request_origin or "*"
    if not request_origin:
        return None
    return request_origin if request_origin in ALLOWED_ORIGINS else None

def origin_explicitly_allowed(request_origin: Optional[str]) -> bool:
    """True only for an Origin listed by name — never via '*' or when absent."""
    return bool(request_origin) and request_origin != "*" and \
        request_origin in ALLOWED_ORIGINS

LOOPBACK_HOSTS = frozenset(["127.0.0.1", "localhost", "::1"])

# ──────────────────────────────────────────────────────────────────────
# HANDLER
# ──────────────────────────────────────────────────────────────────────

class ProxyHandler(BaseHTTPRequestHandler):
    server_version = f"JarvisProxy/{PROXY_VERSION}"
    sys_version    = ""

    # Silence BaseHTTPRequestHandler's stderr logs — we use structured logs.
    def log_message(self, format: str, *args) -> None:    # noqa: A002
        return

    # ── CORS ──
    def _cors(self, origin_value: Optional[str]) -> None:
        if origin_value:
            self.send_header("Access-Control-Allow-Origin",  origin_value)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", ALLOWED_METHODS)
        self.send_header("Access-Control-Allow-Headers", ALLOWED_HEADERS)
        self.send_header("Access-Control-Max-Age",       "86400")

    def _send_json(self, status: int, payload: dict, origin_value: Optional[str] = None) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._cors(origin_value)
        self.end_headers()
        self.wfile.write(body)

    def _send_passthrough(self, status: int, body: bytes, content_type: str,
                          origin_value: Optional[str] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type",   content_type or "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control",  "no-store")
        self._cors(origin_value)
        self.end_headers()
        self.wfile.write(body)

    # ── verb handlers ──
    def do_OPTIONS(self) -> None:                   # noqa: N802
        origin = self.headers.get("Origin")
        allowed = resolve_origin(origin)
        if origin and not allowed:
            self._send_json(403, {"error": {"type": "forbidden_origin",
                                            "message": "origin not in allowlist"}})
            return
        self.send_response(204)
        self._cors(allowed)
        self.end_headers()

    def do_GET(self) -> None:                       # noqa: N802
        origin  = self.headers.get("Origin")
        allowed = resolve_origin(origin)
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", **STATS.snapshot()}, allowed)
            return
        self._send_json(404, {"error": {"type": "not_found", "message": "no such route"}}, allowed)

    def do_POST(self) -> None:                      # noqa: N802
        start = time.time()
        origin  = self.headers.get("Origin")
        allowed = resolve_origin(origin)
        client  = self.headers.get("X-Jarvis-Client", "unknown")
        request_id = self.headers.get("X-Request-Id", _gen_request_id())

        # CORS origin check
        if origin and not allowed:
            STATS.bump(ok=False)
            log_event("request.rejected", reason="forbidden_origin", origin=origin,
                      request_id=request_id, path=self.path)
            self._send_json(403, {"error": {"type": "forbidden_origin",
                                            "message": "origin not in allowlist"}})
            return

        # Bearer token (if configured)
        if AUTH_TOKEN:
            auth = self.headers.get("Authorization", "")
            ok_tok = auth.startswith("Bearer ") and \
                     _ct_eq(auth[len("Bearer "):].strip(), AUTH_TOKEN)
            if not ok_tok:
                STATS.bump(ok=False)
                log_event("request.rejected", reason="bad_auth_token",
                          request_id=request_id, path=self.path)
                self._send_json(401, {"error": {"type": "unauthorized",
                                                "message": "invalid bearer token"}}, allowed)
                return
        elif not origin_explicitly_allowed(origin):
            # No shared secret configured: an allowlisted Origin is the only
            # gate, so fail closed when it is missing or matched only by '*'.
            STATS.bump(ok=False)
            log_event("request.rejected", reason="origin_required", origin=origin,
                      request_id=request_id, path=self.path)
            self._send_json(403, {"error": {"type": "forbidden_origin",
                                            "message": "allowlisted Origin or bearer token required"}},
                            allowed)
            return

        # Route
        if self.path != "/v1/messages":
            STATS.bump(ok=False)
            self._send_json(404, {"error": {"type": "not_found",
                                            "message": "no such route"}}, allowed)
            return

        # Read body with size cap
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            STATS.bump(ok=False)
            self._send_json(400, {"error": {"type": "bad_request",
                                            "message": "invalid Content-Length"}}, allowed)
            return
        if length <= 0:
            STATS.bump(ok=False)
            self._send_json(400, {"error": {"type": "bad_request",
                                            "message": "empty body"}}, allowed)
            return
        if length > MAX_BODY_BYTES:
            STATS.bump(ok=False)
            log_event("request.rejected", reason="payload_too_large",
                      request_id=request_id, length=length)
            self._send_json(413, {"error": {"type": "payload_too_large",
                                            "message": f"max {MAX_BODY_BYTES} bytes"}}, allowed)
            return
        try:
            body = self.rfile.read(length)
        except Exception as e:  # noqa: BLE001
            STATS.bump(ok=False)
            log_event("request.read_failed", error=str(e), request_id=request_id)
            self._send_json(400, {"error": {"type": "bad_request",
                                            "message": "could not read body"}}, allowed)
            return

        # Quick JSON sanity check — Anthropic will reject malformed anyway,
        # but failing fast here gives a clearer error to the client.
        try:
            json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            STATS.bump(ok=False)
            self._send_json(400, {"error": {"type": "bad_request",
                                            "message": "body must be valid JSON"}}, allowed)
            return

        # Build upstream headers — STRIP x-api-key, inject server-side key
        upstream_headers = self._sanitise_headers()
        upstream_headers["x-api-key"]        = ANTHROPIC_API_KEY
        upstream_headers["anthropic-version"] = self.headers.get(
            "anthropic-version", ANTHROPIC_VERSION
        )
        upstream_headers["content-type"] = "application/json"

        # Forward
        upstream_url = f"{ANTHROPIC_BASE_URL}/v1/messages"
        status, resp_body, resp_ctype, upstream_err = self._forward(
            upstream_url, body, upstream_headers, request_id
        )

        # Log + reply
        elapsed_ms = round((time.time() - start) * 1000, 1)
        ok = 200 <= status < 300
        STATS.bump(ok=ok)
        log_event(
            "request.completed",
            request_id=request_id, client=client, path=self.path,
            status=status, upstream_error=upstream_err,
            length=len(body), response_length=len(resp_body),
            ms=elapsed_ms,
        )
        self._send_passthrough(status, resp_body, resp_ctype, allowed)

    # ── helpers ──
    def _sanitise_headers(self) -> dict:
        out = {}
        for k, v in self.headers.items():
            lk = k.lower()
            if lk in HOP_BY_HOP or lk in CLIENT_FORBIDDEN_HEADERS:
                continue
            if lk.startswith("sec-") or lk.startswith("proxy-"):
                continue
            out[lk] = v
        return out

    def _forward(self, url: str, body: bytes, headers: dict,
                 request_id: str) -> Tuple[int, bytes, str, Optional[str]]:
        if not ANTHROPIC_API_KEY:
            return 500, json.dumps({
                "error": {"type": "config_error",
                          "message": "proxy missing ANTHROPIC_API_KEY"}
            }).encode("utf-8"), "application/json", "no_api_key"

        req = urllib.request.Request(url=url, data=body, method="POST")
        for k, v in headers.items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=UPSTREAM_TIMEOUT) as resp:
                return resp.status, resp.read(), resp.headers.get_content_type(), None
        except urllib.error.HTTPError as e:
            # Anthropic returned non-2xx — pass through body + status
            try:    resp_body = e.read()
            except Exception:  # noqa: BLE001
                resp_body = json.dumps({"error": {"type": "upstream_error",
                                                  "message": str(e)}}).encode("utf-8")
            ctype = e.headers.get_content_type() if e.headers else "application/json"
            log_event("upstream.http_error", request_id=request_id,
                      status=e.code, reason=str(e.reason))
            return e.code, resp_body, ctype, f"http_{e.code}"
        except urllib.error.URLError as e:
            log_event("upstream.network_error", request_id=request_id, error=str(e.reason))
            return 502, json.dumps({"error": {"type": "upstream_unavailable",
                                              "message": str(e.reason)}}).encode("utf-8"), \
                   "application/json", "network_error"
        except socket.timeout:
            log_event("upstream.timeout", request_id=request_id)
            return 504, json.dumps({"error": {"type": "upstream_timeout",
                                              "message": f"no response in {UPSTREAM_TIMEOUT}s"}}).encode("utf-8"), \
                   "application/json", "timeout"
        except Exception as e:  # noqa: BLE001
            log_event("upstream.unexpected", request_id=request_id, error=repr(e))
            return 500, json.dumps({"error": {"type": "proxy_error",
                                              "message": str(e)}}).encode("utf-8"), \
                   "application/json", "internal"


# ──────────────────────────────────────────────────────────────────────
# UTILITIES
# ──────────────────────────────────────────────────────────────────────

def _gen_request_id() -> str:
    return f"req_{int(time.time()*1000):x}{os.getpid():x}"

def _ct_eq(a: str, b: str) -> bool:
    """Constant-time comparison for shared-secret tokens."""
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a.encode(), b.encode()):
        result |= x ^ y
    return result == 0

# ──────────────────────────────────────────────────────────────────────
# SERVER LIFECYCLE
# ──────────────────────────────────────────────────────────────────────

def preflight_checks() -> None:
    problems = []
    if not ANTHROPIC_API_KEY:
        problems.append("ANTHROPIC_API_KEY is not set")
    if not (1 <= PROXY_PORT <= 65535):
        problems.append(f"JARVIS_PROXY_PORT out of range: {PROXY_PORT}")
    if (TLS_CERT and not TLS_KEY) or (TLS_KEY and not TLS_CERT):
        problems.append("JARVIS_PROXY_CERT and JARVIS_PROXY_KEY must both be set")
    if TLS_CERT and not os.path.isfile(TLS_CERT):
        problems.append(f"TLS cert not found: {TLS_CERT}")
    if TLS_KEY and not os.path.isfile(TLS_KEY):
        problems.append(f"TLS key  not found: {TLS_KEY}")
    if "*" in ALLOWED_ORIGINS and not AUTH_TOKEN and PROXY_HOST not in LOOPBACK_HOSTS:
        problems.append("JARVIS_ALLOWED_ORIGINS='*' without JARVIS_AUTH_TOKEN on a "
                        f"non-loopback host ({PROXY_HOST}) is an open relay for "
                        "ANTHROPIC_API_KEY — set explicit origins or a token")
    if problems:
        for p in problems: log_event("config.error", problem=p)
        sys.exit(2)

    if not (TLS_CERT and TLS_KEY):
        log_event("config.warning",
                  message="TLS disabled — running HTTP. Set JARVIS_PROXY_CERT + JARVIS_PROXY_KEY for production.")
    if "*" in ALLOWED_ORIGINS:
        log_event("config.warning",
                  message="CORS origin is '*' — anyone on the internet can call this proxy. Set JARVIS_ALLOWED_ORIGINS.")
    if not AUTH_TOKEN:
        log_event("config.warning",
                  message="No JARVIS_AUTH_TOKEN set — proxy accepts unauthenticated requests from allowlisted origins.")

def serve_forever() -> int:
    server = ThreadingHTTPServer((PROXY_HOST, PROXY_PORT), ProxyHandler)
    server.daemon_threads = True

    if TLS_CERT and TLS_KEY:
        try:
            ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
            ctx.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        except Exception as e:  # noqa: BLE001
            log_event("tls.error", error=str(e))
            server.server_close()
            return 3
    else:
        scheme = "http"

    stop = threading.Event()
    def _sig(_signo, _frame):
        log_event("signal.received", signo=_signo)
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT,  _sig)

    log_event("server.listening",
              scheme=scheme, host=PROXY_HOST, port=PROXY_PORT,
              anthropic_base=ANTHROPIC_BASE_URL,
              allowed_origins=ALLOWED_ORIGINS,
              auth_required=bool(AUTH_TOKEN),
              max_body_bytes=MAX_BODY_BYTES)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        log_event("server.stopped")
    return 0

# ──────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="proxy.py",
        description="JARVIS Anthropic API proxy (stdlib only)")
    ap.add_argument("--check", action="store_true",
                    help="run config preflight checks and exit")
    ap.add_argument("--version", action="store_true",
                    help="print version and exit")
    args = ap.parse_args(argv)
    if args.version:
        print(PROXY_VERSION); return 0
    if args.check:
        preflight_checks()
        log_event("config.ok",
                  port=PROXY_PORT, host=PROXY_HOST,
                  tls=bool(TLS_CERT and TLS_KEY),
                  origins=ALLOWED_ORIGINS,
                  auth_required=bool(AUTH_TOKEN))
        return 0

    preflight_checks()
    return serve_forever()

if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        log_event("fatal", error=repr(e))
        sys.exit(4)

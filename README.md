# com.claw.jarvis.proxy — Anthropic API Proxy

The piece that takes the API key out of the browser. The HUD calls
`Anthonys-Mac-mini.local:8443/v1/messages`; this proxy injects the
server-side `ANTHROPIC_API_KEY` and forwards to `api.anthropic.com`.
The browser never sees the real key.

```
┌─────────────────┐    POST /v1/messages    ┌──────────────────┐
│  JARVIS HUD     │ ──────────────────────▶ │  This proxy      │
│  (Vercel)       │   no API key in browser │  Mac M4 Mini     │
│                 │                         │  :8443           │
└─────────────────┘                         └──────────────────┘
                                                     │
                                          inject     │  x-api-key
                                          server key │  (server-side)
                                                     ▼
                                            ┌──────────────────┐
                                            │ api.anthropic.com│
                                            └──────────────────┘
```

Stdlib only. No `requests`, no `aiohttp`, no `cryptography`. Threaded.
Structured JSON logging. Constant-time bearer-token comparison.

## Files

| Path | Purpose |
|---|---|
| `proxy.py` | The proxy server. ~470 lines, stdlib only. |
| `proxy-run.sh` | Env loader. Sources `.env` (chmod 600), refuses world-readable secrets. |
| `com.claw.jarvis.proxy.plist` | macOS LaunchDaemon. Runs at boot as user `anthony`. |
| `.env.example` | Template for the live `.env`. |
| `generate-cert.sh` | One-line openssl helper for self-signed TLS certs. |
| `tests/test_proxy.py` | 29-case unittest suite against a mock upstream. |

## Install on the Mac

```bash
# 0. Sanity: nothing else owns :8443 already
lsof -nP -iTCP:8443 -sTCP:LISTEN

# 1. Land files (assuming they sit in ~/OpenClaw/jarvis/)
mkdir -p ~/OpenClaw/jarvis/{certs,logs,tests}
cd ~/OpenClaw/jarvis
chmod +x proxy.py proxy-run.sh generate-cert.sh

# 2. Set up env (NEVER commit .env)
cp .env.example .env
chmod 600 .env
$EDITOR .env
#   → set ANTHROPIC_API_KEY
#   → set JARVIS_ALLOWED_ORIGINS to your Vercel HUD origin
#   → optional: set JARVIS_AUTH_TOKEN  (openssl rand -hex 32)

# 3. Generate self-signed cert (Safari/Chrome won't trust until step 4)
./generate-cert.sh Anthonys-Mac-mini.local

# 4. Trust the cert system-wide so Safari + Chrome accept it
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain certs/server.crt

# 5. Dry-run config check (no bind)
python3 proxy.py --check

# 6. Foreground smoke test
python3 proxy.py
# In another shell:
curl -k https://Anthonys-Mac-mini.local:8443/healthz
# Ctrl-C when satisfied.

# 7. Install LaunchDaemon (auto-start at boot)
sudo cp com.claw.jarvis.proxy.plist /Library/LaunchDaemons/
sudo chown root:wheel /Library/LaunchDaemons/com.claw.jarvis.proxy.plist
sudo chmod 644       /Library/LaunchDaemons/com.claw.jarvis.proxy.plist
sudo plutil -lint    /Library/LaunchDaemons/com.claw.jarvis.proxy.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/com.claw.jarvis.proxy.plist

# 8. Confirm it's live
curl -k https://Anthonys-Mac-mini.local:8443/healthz | python3 -m json.tool
sudo launchctl print system/com.claw.jarvis.proxy | head -30
```

## The HUD one-line change

`index.html`, find this line:

```js
const API_ENDPOINT  = 'https://api.anthropic.com/v1/messages';
```

Replace with:

```js
const API_ENDPOINT  = 'https://Anthonys-Mac-mini.local:8443/v1/messages';
```

That is the entire required change. Everything else in the HUD keeps
working as-is — the proxy strips any `x-api-key` the HUD sends and
substitutes its own. The localStorage flow still works for compatibility;
its value is now meaningless and can be cleaned up in a follow-up.

If you set `JARVIS_AUTH_TOKEN`, the HUD also needs to send:

```js
'Authorization': 'Bearer ' + JARVIS_AUTH_TOKEN
```

— but unless you bake the token into the HTML (and lose its secrecy),
this is only useful if the HUD has its own auth flow.

Without a token the proxy fails closed: `POST /v1/messages` needs an
`Origin` that is listed by name in `JARVIS_ALLOWED_ORIGINS` (a missing
`Origin`, or one matched only by `*`, gets `403`), and `--check` / startup
refuse `JARVIS_ALLOWED_ORIGINS=*` on a non-loopback host. Non-browser
clients can still forge `Origin`, so set `JARVIS_AUTH_TOKEN` for real
authentication.

## CLI reference

```
python3 proxy.py            # serve (reads env)
python3 proxy.py --check    # validate config + warn, no bind, exit
python3 proxy.py --version  # print version, exit
```

## Environment variables

| Var | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | **required** | Your sk-ant-… key. Server-side only. |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com` | Upstream override (testing). |
| `JARVIS_PROXY_HOST` | `0.0.0.0` | Listen interface. Use `127.0.0.1` to lock to localhost. |
| `JARVIS_PROXY_PORT` | `8443` | Listen port. |
| `JARVIS_PROXY_CERT` | _(unset)_ | TLS cert path. Without it, server runs HTTP. |
| `JARVIS_PROXY_KEY`  | _(unset)_ | TLS key path. |
| `JARVIS_ALLOWED_ORIGINS` | `*` | CORS allowlist (comma-separated). `*` needs `JARVIS_AUTH_TOKEN` or a loopback host. |
| `JARVIS_AUTH_TOKEN` | _(unset)_ | Optional shared secret; if set, `Authorization: Bearer <token>` required. |
| `JARVIS_MAX_BODY_BYTES` | `10485760` | 10 MiB payload cap. |
| `JARVIS_UPSTREAM_TIMEOUT` | `120` | Upstream timeout (seconds). |

## Endpoints

| Verb | Path | Behaviour |
|---|---|---|
| `OPTIONS` | `*` | CORS preflight. Echoes origin if allowlisted, else 403. |
| `GET` | `/healthz` | `200 OK` with JSON: uptime, request counts, version, TLS flag. |
| `POST` | `/v1/messages` | Forwards to `${ANTHROPIC_BASE_URL}/v1/messages` with server-side key. |
| `*` | anything else | `404 not_found` (JSON). |

## Security guarantees (and what tests prove)

| Guarantee | Test |
|---|---|
| Client-supplied `x-api-key` is stripped, never forwarded | `test_client_x_api_key_is_stripped_and_server_key_is_injected` |
| Server-side key is the one Anthropic actually receives | same test, inspects mock upstream's captured headers |
| Origin allowlist enforced on both OPTIONS and POST | `test_cors_preflight_rejects_unlisted_origin`, `test_origin_rejected_on_post` |
| Without a token, missing / wildcard-only Origin is rejected before upstream | `test_no_origin_rejected_without_token`, `test_wildcard_origins_without_token_rejects_post` |
| Startup refuses `*` origins + no token on a non-loopback host | `test_refuses_wildcard_without_token_on_public_host`, `test_refuses_default_config_without_token` |
| Bearer token (if configured) uses constant-time compare | `test_constant_time_eq`, `test_auth_token_constant_time_compare_rejects_wrong` |
| Payload size cap returns 413 | `test_payload_too_large_is_413` |
| Bad JSON returns 400 (doesn't reach upstream) | `test_invalid_json_returns_400` |
| Upstream errors passed through with original status | `test_upstream_error_passed_through` |
| Upstream offline returns 502 | `test_upstream_unreachable_returns_502` |
| Unknown routes return 404 | `test_unknown_route_returns_404`, `test_unknown_post_route_returns_404` |

Run them yourself:

```bash
cd ~/OpenClaw/jarvis
python3 -m unittest tests.test_proxy -v       # expect: 29 OK
```

## Logs

Structured JSON-per-line to `~/OpenClaw/jarvis/logs/proxy.out.log`.
**Request and response bodies are never logged** — only metadata
(status, length, ms, request_id).

```bash
tail -f ~/OpenClaw/jarvis/logs/proxy.out.log | python3 -c '
import sys, json
for line in sys.stdin:
    try: print(json.dumps(json.loads(line), indent=2))
    except: print(line, end="")
'
```

## Operating the LaunchDaemon

```bash
# Live status
sudo launchctl print system/com.claw.jarvis.proxy | head -20

# Restart after config change
sudo launchctl kickstart -k system/com.claw.jarvis.proxy

# Stop entirely
sudo launchctl bootout system/com.claw.jarvis.proxy

# Inspect why a crash occurred
tail -100 ~/OpenClaw/jarvis/logs/proxy.err.log
```

## Known limitations / follow-ups

1. **No SSE streaming pass-through.** v1 buffers the entire upstream
   response before returning. Fine for the current HUD (fake-streams
   client-side). If a future HUD wants real SSE, add `stream: true`
   detection and chunked relay. Defer until needed.
2. **`launchctl load` vs `bootstrap` deprecation.** `launchctl load -w`
   still works in macOS Sequoia but emits a deprecation notice.
   This README uses the modern `bootstrap` / `bootout` forms.
3. **Cert renewal not automated.** `generate-cert.sh` issues 825-day
   certs (Safari's max). Re-run + re-trust before expiry. Could be a
   follow-up: a launchd timer that warns 60 days before expiry.
4. **localStorage cleanup in HUD pending.** The HUD still shows the
   API-key modal because we cannot touch `index.html` in this scope.
   Once you flip the URL, the modal becomes a no-op — recommend a
   follow-up session to remove the modal entirely and replace with a
   "proxy connected" status indicator.
5. **No request quota / rate limit.** If `JARVIS_AUTH_TOKEN` leaks, an
   attacker can burn through your Anthropic budget. Mitigation:
   rotate the token, or add a simple in-memory token-bucket limiter.
6. **TLS is opt-in.** The proxy will run HTTP if `JARVIS_PROXY_CERT`
   and `JARVIS_PROXY_KEY` are unset, with a startup warning. Never
   ship to production without TLS.

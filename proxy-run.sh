#!/usr/bin/env bash
# proxy-run.sh — env loader + python exec wrapper.
# Lives at ~/OpenClaw/jarvis/proxy-run.sh. Sourced by the launchd plist.
# Keeps ANTHROPIC_API_KEY out of the world-readable plist file.

set -euo pipefail

JARVIS_HOME="${JARVIS_HOME:-/Users/anthony/OpenClaw/jarvis}"
ENV_FILE="${JARVIS_HOME}/.env"
PROXY_PY="${JARVIS_HOME}/proxy.py"
PYTHON="${PYTHON:-/usr/bin/python3}"

cd "$JARVIS_HOME"

if [[ -f "$ENV_FILE" ]]; then
    # Permissions sanity — refuse to source a world-readable .env
    perms="$(stat -f '%A' "$ENV_FILE" 2>/dev/null || stat -c '%a' "$ENV_FILE" 2>/dev/null || echo '???')"
    if [[ "$perms" != "600" && "$perms" != "400" ]]; then
        echo "{\"ts\":\"$(date -u +%FT%TZ)\",\"event\":\"env.insecure\",\"perms\":\"$perms\",\"hint\":\"chmod 600 $ENV_FILE\"}" >&2
        exit 2
    fi
    # shellcheck disable=SC2046
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
else
    echo "{\"ts\":\"$(date -u +%FT%TZ)\",\"event\":\"env.missing\",\"path\":\"$ENV_FILE\"}" >&2
    exit 2
fi

if [[ ! -f "$PROXY_PY" ]]; then
    echo "{\"ts\":\"$(date -u +%FT%TZ)\",\"event\":\"proxy.missing\",\"path\":\"$PROXY_PY\"}" >&2
    exit 2
fi

exec "$PYTHON" "$PROXY_PY"

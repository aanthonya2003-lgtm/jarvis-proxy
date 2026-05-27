#!/usr/bin/env bash
# generate-cert.sh — produce a self-signed TLS cert for the JARVIS proxy.
# Uses macOS-shipped openssl. No external deps.

set -euo pipefail

JARVIS_HOME="${JARVIS_HOME:-$HOME/OpenClaw/jarvis}"
CERT_DIR="${JARVIS_HOME}/certs"
HOSTNAME_LOCAL="${1:-Anthonys-Mac-mini.local}"
DAYS="${DAYS:-825}"   # Safari max cert validity since iOS 13

mkdir -p "$CERT_DIR"
cd "$CERT_DIR"

if [[ -f server.key || -f server.crt ]]; then
    echo "refusing to overwrite existing certs in $CERT_DIR"
    echo "delete them manually first if you really want to regenerate"
    exit 1
fi

cat > openssl.cnf <<EOF
[req]
distinguished_name = req
prompt             = no
x509_extensions    = v3_req

[req_distinguished_name]
CN = ${HOSTNAME_LOCAL}
O  = OpenClaw Systems
OU = JARVIS Proxy

[v3_req]
subjectAltName   = @alt
keyUsage         = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
basicConstraints = critical, CA:FALSE

[alt]
DNS.1 = ${HOSTNAME_LOCAL}
DNS.2 = localhost
IP.1  = 127.0.0.1
EOF

openssl req -x509 -nodes \
    -newkey rsa:4096 \
    -keyout server.key \
    -out    server.crt \
    -days   "$DAYS" \
    -config openssl.cnf

chmod 600 server.key
chmod 644 server.crt
rm  -f openssl.cnf

echo ""
echo "── CERT CREATED ──────────────────────────────"
echo "  cert : $CERT_DIR/server.crt"
echo "  key  : $CERT_DIR/server.key"
echo "  CN   : $HOSTNAME_LOCAL"
echo "  ttl  : $DAYS days"
echo ""
echo "Next: trust the cert in macOS Keychain so Safari/Chrome accept it:"
echo "  sudo security add-trusted-cert -d -r trustRoot \\"
echo "    -k /Library/Keychains/System.keychain $CERT_DIR/server.crt"
echo ""
echo "Then point .env at it:"
echo "  JARVIS_PROXY_CERT=$CERT_DIR/server.crt"
echo "  JARVIS_PROXY_KEY=$CERT_DIR/server.key"

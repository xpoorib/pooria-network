#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$ROOT/tests/tmp"
rm -rf "$TMP"
mkdir -p "$TMP"

# Generate ephemeral localhost CA + server cert (SAN: DNS:localhost, IP:127.0.0.1) using OpenSSL CLI.
if command -v openssl >/dev/null 2>&1; then
  cat > "$TMP/ext.cnf" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/ca.key" -out "$TMP/ca.pem" \
    -days 2 -subj "/CN=POORIA Test CA" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$TMP/srv.key" -out "$TMP/srv.csr" \
    -subj "/CN=localhost" 2>/dev/null
  openssl x509 -req -in "$TMP/srv.csr" -CA "$TMP/ca.pem" -CAkey "$TMP/ca.key" \
    -CAcreateserial -out "$TMP/srv.crt" -days 2 -extfile "$TMP/ext.cnf" 2>/dev/null
  export PN_TEST_CA="$TMP/ca.pem"
  export PN_TEST_CERT="$TMP/srv.crt"
  export PN_TEST_KEY="$TMP/srv.key"
fi

echo "==> Running C core tests..."
"$ROOT/build/test_core"

echo "==> Running C network/TLS/event-loop tests..."
"$ROOT/build/test_net"

echo "==> Running C protocol integration tests..."
"$ROOT/build/test_proto"

echo "==> Running CLI smoke checks..."
"$ROOT/build/poorianet" version
"$ROOT/build/poorianet" capabilities >/dev/null
"$ROOT/build/poorianet" dns localhost 80 >/dev/null

echo "==> Running examples smoke checks..."
"$ROOT/build/ex_http_client" >/dev/null
"$ROOT/build/ex_multiplayer" >/dev/null
"$ROOT/build/ex_file_transfer" >/dev/null

POR_BIN="${POR:-por}"
if command -v "$POR_BIN" >/dev/null 2>&1 || [ -x "$POR_BIN" ]; then
  echo "==> Running POORIA 0.1.0 module suite with $POR_BIN..."
  "$POR_BIN" run "$ROOT/tests/test_por_suite.pooria"
  "$POR_BIN" run "$ROOT/examples/pooria/http_demo.pooria"
  "$POR_BIN" run "$ROOT/examples/pooria/rpc_demo.pooria"
  "$POR_BIN" run "$ROOT/examples/pooria/integrations_demo.pooria"
else
  echo "SKIP: POORIA compiler '$POR_BIN' not found (set POR=/path/to/por)"
fi

rm -rf "$TMP"
echo "==> ALL TESTS PASSED"

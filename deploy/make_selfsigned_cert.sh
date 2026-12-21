#!/usr/bin/env bash
# Create a SELF-SIGNED TLS certificate for testing the HTTPS deployment.
# Usage: deploy/make_selfsigned_cert.sh [hostname] [output_dir]
# For production use a certificate from your CA (or Let's Encrypt) instead.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # keep "/CN=..." intact when run under Git Bash on Windows

HOST="${1:-localhost}"
OUT="${2:-certs}"
mkdir -p "$OUT"

openssl req -x509 -nodes -newkey rsa:2048 -sha256 -days 365 \
  -keyout "$OUT/soc.key" -out "$OUT/soc.crt" \
  -subj "/CN=$HOST/O=SOC Log Analyzer (self-signed)" \
  -addext "subjectAltName=DNS:$HOST,DNS:localhost,IP:127.0.0.1"

chmod 600 "$OUT/soc.key"
echo "Created $OUT/soc.crt and $OUT/soc.key for $HOST (valid 365 days)."
echo "Copy them to /etc/nginx/certs/ and keep soc.key private. Browsers will warn: it is self-signed."

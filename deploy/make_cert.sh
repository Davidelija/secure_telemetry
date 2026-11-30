#!/usr/bin/env bash
# Make a self-signed TLS certificate for the services, outside the repo.
# Usage: deploy/make_cert.sh [hostname]
set -euo pipefail
HOST="${1:-daily-server.research.colostate.edu}"
DIR="${CERT_DIR:-$HOME/certs}"
mkdir -p "$DIR" && chmod 700 "$DIR"
openssl req -x509 -newkey rsa:2048 -nodes -days 90 \
  -keyout "$DIR/key.pem" -out "$DIR/cert.pem" \
  -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST"
chmod 600 "$DIR/key.pem"
echo "Certificate: $DIR/cert.pem  (copy this one to the laptop running the vehicle agent)"
echo "Private key: $DIR/key.pem   (never copy or commit this)"

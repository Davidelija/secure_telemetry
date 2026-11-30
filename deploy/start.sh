#!/usr/bin/env bash
# Start both services in tmux so they keep running after you log out.
#   download (api.py)    on API_PORT    (default 4106)
#   ingest   (ingest.py) on INGEST_PORT (default 4107)
# Request logs (for the sequence diagrams) go to run/api.log and run/ingest.log.
set -euo pipefail
cd "$(dirname "$0")/.."
API_PORT="${API_PORT:-4106}"
INGEST_PORT="${INGEST_PORT:-4107}"
CERT="${CERT:-$HOME/certs/cert.pem}"
KEY="${KEY:-$HOME/certs/key.pem}"

[ -f "$CERT" ] && [ -f "$KEY" ] || { echo "No certificate. Run deploy/make_cert.sh first."; exit 1; }
[ -d .venv ] || { echo "No .venv. Run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"; exit 1; }
for port in "$API_PORT" "$INGEST_PORT"; do
  if python3 -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1', $port)) != 0)"; then
    echo "Port $port is already in use."; exit 1
  fi
done
mkdir -p run

TLS="--ssl-certfile $CERT --ssl-keyfile $KEY"
tmux new-session -d -s telemetry-api \
  "source .venv/bin/activate && uvicorn api:app --host 0.0.0.0 --port $API_PORT $TLS --no-access-log 2>&1 | tee -a run/api.log"
tmux new-session -d -s telemetry-ingest \
  "source .venv/bin/activate && uvicorn ingest:app --host 0.0.0.0 --port $INGEST_PORT $TLS --no-access-log 2>&1 | tee -a run/ingest.log"
sleep 2
tmux ls | grep telemetry
echo "Download page: https://$(hostname -f):$API_PORT"
echo "Ingest:        https://$(hostname -f):$INGEST_PORT/logs"

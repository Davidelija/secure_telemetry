"""Ingest service: where the vehicle agent uploads its encrypted logs.

    POST /logs   body = stored-log text (the ISO-TP frames recorded on the bus)
                 header Authorization: Bearer <device token>

The ingest service cannot read the logs: it never has a VIN password, so it
never holds a decryption key. It only decides whether to accept an upload:

  401  missing or unknown device token          (D1 unregistered device)
  409  this exact log was already uploaded      (D2 replayed upload)
  400  not a well-formed ISO-TP log             (malformed input)
  413  larger than MAX_BYTES
  429  too many failures from this client
  201  stored in encrypted_logs/ as <UTC time>-<8 hex of its SHA-256>

Device tokens are 256-bit random values made by tools/provision_device.py. Only
their SHA-256 is kept, in instance/devices.json (outside git), so the server
never stores a usable upload credential. Tampering with ciphertext cannot be
detected here; it is caught when a user opens the log (GCM tags, see securelog.py).

Run:   uvicorn ingest:app --host 0.0.0.0 --port 4107
HTTPS: add --ssl-certfile ~/certs/cert.pem --ssl-keyfile ~/certs/key.pem
"""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

import securelog
from securelog import NONCE_LEN, LogError, isotp_messages
from service_common import RateLimiter, client_ip, harden

MAX_BYTES = 512 * 1024
INSTANCE_DIR = Path(os.environ.get("INSTANCE_DIR", Path(__file__).resolve().parent / "instance"))

app = FastAPI(title="Secure telemetry ingest", docs_url=None, redoc_url=None, openapi_url=None)
harden(app, "ingest")
limiter = RateLimiter()


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def load_devices() -> dict:
    path = INSTANCE_DIR / "devices.json"
    return json.loads(path.read_text()) if path.is_file() else {}


def received_path() -> Path:
    return INSTANCE_DIR / "received.txt"


def already_received(digest: str) -> bool:
    path = received_path()
    return path.is_file() and digest in path.read_text().split()


def authenticate(request: Request, ip: str) -> dict:
    auth = request.headers.get("authorization", "")
    device = load_devices().get(token_hash(auth[7:])) if auth.startswith("Bearer ") else None
    if not device:
        limiter.fail(ip)
        raise HTTPException(401, "Unknown device.")
    return device


@app.post("/logs", status_code=201)
async def upload(request: Request) -> dict:
    ip = client_ip(request)
    limiter.check(ip)
    device = authenticate(request, ip)

    body = await request.body()
    if len(body) > MAX_BYTES:
        raise HTTPException(413, "Log too large.")
    try:
        messages = list(isotp_messages(body.decode("ascii")))
    except (UnicodeDecodeError, LogError):
        limiter.fail(ip)
        raise HTTPException(400, "Not a valid ISO-TP log.") from None
    if len(messages) < 2 or any(len(m) < NONCE_LEN + 16 for m in messages):
        limiter.fail(ip)
        raise HTTPException(400, "Not a valid ISO-TP log.")

    digest = hashlib.sha256(body).hexdigest()
    if already_received(digest):
        limiter.fail(ip)
        raise HTTPException(409, "This log was already uploaded.")

    log_dir = securelog.LOG_DIR
    log_dir.mkdir(exist_ok=True)
    INSTANCE_DIR.mkdir(exist_ok=True)
    name = f"{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{digest[:8]}"
    with open(log_dir / name, "xb") as f:      # "x": never overwrite a log
        f.write(body)
    with open(received_path(), "a") as f:
        f.write(digest + "\n")
    return {"stored": name, "messages": len(messages), "device_vin": device["vin"]}

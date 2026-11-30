"""Download service: the API and web page for logs a VIN and password unlock.

The server keeps only encrypted logs, in encrypted_logs/. The VIN and password
derive the AES key; a log belongs to the caller only if the whole log opens
(every GCM tag verifies, header, order and end message included, see
securelog.py). Nothing on the server records which VIN a file belongs to, so
being able to open a file is the only proof of access.

Endpoints (the password always goes in the X-Password header, never the URL):
  GET /files?vin=VIN          the logs this VIN + password open
  GET /files/{name}?vin=VIN            one of those logs, decrypted to candump text
  GET /files/{name}/encrypted?vin=VIN  the same log exactly as stored (ISO-TP frames,
                                       ciphertext), for comparing the two
  GET /                       the web page (web/), which calls the two above

Denials: a wrong password, an unknown VIN, a VIN with no logs and a log that
is not yours or was altered all get the same 401 "Invalid VIN or password."
After 5 failures in 5 minutes a client gets 429.

Run:   uvicorn api:app --host 0.0.0.0 --port 4106
HTTPS: add --ssl-certfile ~/certs/cert.pem --ssl-keyfile ~/certs/key.pem
"""
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

import securelog
from securelog import LogError, check_vin_password, decrypt_stored_log, derive_key
from service_common import RateLimiter, client_ip, harden

GENERIC = "Invalid VIN or password."
WEB_DIR = Path(__file__).resolve().parent / "web"

app = FastAPI(title="Secure telemetry download", docs_url=None, redoc_url=None, openapi_url=None)
harden(app, "download")
limiter = RateLimiter()


def stored_logs():
    d = securelog.LOG_DIR
    return sorted(p for p in d.iterdir() if p.is_file()) if d.is_dir() else []


def try_open(key, vin, path):
    """The log's decrypted lines, or None if this key cannot open all of it."""
    try:
        return decrypt_stored_log(key, vin, path.read_text(encoding="ascii"))
    except (OSError, UnicodeDecodeError, LogError):
        return None


def deny(ip):
    limiter.fail(ip)
    raise HTTPException(401, GENERIC)


def credentials(vin, password, ip):
    """Validate the inputs and return (VIN, key). Never logs the password."""
    limiter.check(ip)
    vin = vin.upper()
    if not securelog.VIN_RE.fullmatch(vin):
        raise HTTPException(422, "VIN must be 17 characters, A-Z (no I, O, Q) and 0-9.")
    if not check_vin_password(vin, password):
        deny(ip)
    return vin, derive_key(vin, password)


@app.get("/files")
def list_files(request: Request, vin: Annotated[str, Query(max_length=17)],
               x_password: Annotated[str, Header()] = "") -> dict:
    ip = client_ip(request)
    vin, key = credentials(vin, x_password, ip)
    names = [p.name for p in stored_logs() if try_open(key, vin, p) is not None]
    if not names:
        deny(ip)
    return {"vin": vin, "files": names}


def owned_log(name, vin, key, ip):
    """(path, decrypted lines) for a stored log this VIN + key opens, else 401."""
    path = (securelog.LOG_DIR / name).resolve()
    inside = path.parent == securelog.LOG_DIR.resolve() and path.is_file()
    lines = try_open(key, vin, path) if inside else None
    if lines is None:
        deny(ip)       # missing, someone else's or altered: same answer, no hints
    return path, lines


@app.get("/files/{name}")
def download(request: Request, name: str, vin: Annotated[str, Query(max_length=17)],
             x_password: Annotated[str, Header()] = "") -> PlainTextResponse:
    ip = client_ip(request)
    vin, key = credentials(vin, x_password, ip)
    _, lines = owned_log(name, vin, key, ip)
    return PlainTextResponse("\n".join(lines) + "\n", headers={
        "Content-Disposition": f'attachment; filename="{name}_decrypted.log"'})


@app.get("/files/{name}/encrypted")
def download_encrypted(request: Request, name: str, vin: Annotated[str, Query(max_length=17)],
                       x_password: Annotated[str, Header()] = "") -> PlainTextResponse:
    """The stored ciphertext. Same check as the decrypted download: handing it to
    anyone would give them material for offline password guessing."""
    ip = client_ip(request)
    vin, key = credentials(vin, x_password, ip)
    path, _ = owned_log(name, vin, key, ip)
    return PlainTextResponse(path.read_text(encoding="ascii"), headers={
        "Content-Disposition": f'attachment; filename="{name}_encrypted.txt"'})


if WEB_DIR.is_dir():   # mounted last so the API routes above take priority
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")

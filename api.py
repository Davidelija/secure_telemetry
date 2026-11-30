"""HTTP API and web page for the encrypted logs a VIN and password unlock.

The server keeps logs written by encrypt_log.py in encrypted_logs/ next to
this script. The VIN and password derive the AES key; a log belongs to the
caller only if every ISO-TP message in it decrypts and every AES-GCM tag
verifies. Nothing on the server records which VIN a file belongs to, so being
able to open a file is the only proof of access.

Endpoints (the password always goes in the X-Password header, never the URL):
  GET /files?vin=VIN          the logs this VIN + password open
  GET /files/{name}?vin=VIN   one of those logs, decrypted to candump text
  GET /                       the web page (web/), which calls the two above

Denials: a wrong password, an unknown VIN and a VIN with no logs all get the
same 401 "Invalid VIN or password." After MAX_FAILS failures in FAIL_WINDOW
seconds a client gets 429 until the window passes.

Run:   uvicorn api:app --host 0.0.0.0 --port 4106
HTTPS: add --ssl-certfile cert.pem --ssl-keyfile key.pem (files outside the repo)
Call:  curl -H "X-Password: PASSWORD" "http://127.0.0.1:4106/files?vin=VIN"
"""
import mimetypes
import time
from pathlib import Path
from typing import Annotated

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from encrypt_log import (CHANNEL, LINE_RE, LOG_DIR, NONCE_LEN, PW_MAX, PW_MIN,
                         RX_ID, TX_ID, VIN_RE, derive_key)

GENERIC = "Invalid VIN or password."
MAX_FAILS = 5          # failed attempts per client ...
FAIL_WINDOW = 300      # ... per this many seconds
WEB_DIR = Path(__file__).resolve().parent / "web"

# Windows can map .js to text/plain in its registry; browsers then refuse to
# run the page's script (we send nosniff). Pin the types we serve.
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")

app = FastAPI(title="Secure telemetry", docs_url=None, redoc_url=None, openapi_url=None)
_fails: dict[str, list[float]] = {}   # client ip -> times of recent failures


def isotp_messages(text):
    """Yield each ISO-TP payload sent on TX_ID.

    Stricter than decrypt_log.reassemble: any line that is not an 8-byte frame
    on TX_ID or RX_ID, any out-of-place or out-of-sequence frame, and a log
    that ends mid-message all raise ValueError.
    """
    buf, need, seq = b"", 0, 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = LINE_RE.fullmatch(line)
        if not m:
            raise ValueError("not a frame")
        can_id, data = int(m[3], 16), bytes.fromhex(m[4])
        if len(data) != 8:
            raise ValueError("frame is not 8 bytes")
        if can_id == RX_ID:                            # flow control
            continue
        if can_id != TX_ID:
            raise ValueError("unexpected CAN ID")
        kind, low = data[0] >> 4, data[0] & 0x0F
        if kind == 0 and not need and 1 <= low <= 7:   # single frame
            yield data[1:1 + low]
        elif kind == 1 and not need:                   # first frame
            need = (low << 8) | data[1]
            if need <= 7:
                raise ValueError("first frame for a short message")
            buf, seq = data[2:], 1
        elif kind == 2 and need and low == seq:        # consecutive frame
            buf += data[1:]
            seq = (seq + 1) & 0x0F
        else:
            raise ValueError("ISO-TP frame out of place")
        if need and len(buf) >= need:
            yield buf[:need]
            buf, need = b"", 0
    if need:
        raise ValueError("log ends mid-message")


def decrypt_file(aesgcm, path):
    """Return the log's candump lines, or None unless every message decrypts."""
    try:
        out = []
        for blob in isotp_messages(path.read_text(encoding="ascii")):
            frame = aesgcm.decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], None)
            if len(frame) < 5 or len(frame) != 5 + frame[4]:  # id(4) dlc(1) data
                return None
            can_id = int.from_bytes(frame[:4], "big")
            width = 8 if can_id > 0x7FF else 3
            out.append(f"{CHANNEL} {can_id:0{width}X}#{frame[5:].hex().upper()}")
        return out or None
    except (OSError, ValueError, InvalidTag):  # ValueError covers bad text too
        return None


def stored_logs():
    return sorted(p for p in LOG_DIR.iterdir() if p.is_file()) if LOG_DIR.is_dir() else []


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def check_rate_limit(ip):
    now = time.time()
    _fails[ip] = [t for t in _fails.get(ip, []) if now - t < FAIL_WINDOW]
    if len(_fails[ip]) >= MAX_FAILS:
        raise HTTPException(429, "Too many attempts. Try again in a few minutes.")


def deny(ip):
    _fails.setdefault(ip, []).append(time.time())
    raise HTTPException(401, GENERIC)


def key_for(vin, password, ip):
    """Validate the inputs and return an AESGCM for them. Never logs the password."""
    check_rate_limit(ip)
    vin = vin.upper()
    if not VIN_RE.fullmatch(vin):
        raise HTTPException(422, "VIN must be 17 characters, A-Z (no I, O, Q) and 0-9.")
    if not PW_MIN <= len(password) <= PW_MAX:
        deny(ip)
    return AESGCM(derive_key(vin, password))


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'")
    return resp


@app.exception_handler(RequestValidationError)
async def bad_request(request: Request, exc: RequestValidationError):
    return JSONResponse({"detail": "Invalid request."}, status_code=422)


@app.get("/files")
def list_files(
    request: Request,
    vin: Annotated[str, Query(max_length=17)],
    x_password: Annotated[str, Header()] = "",
) -> dict:
    ip = client_ip(request)
    aesgcm = key_for(vin, x_password, ip)
    names = [p.name for p in stored_logs() if decrypt_file(aesgcm, p)]
    if not names:
        deny(ip)
    return {"vin": vin.upper(), "files": names}


@app.get("/files/{name}")
def download(
    request: Request,
    name: str,
    vin: Annotated[str, Query(max_length=17)],
    x_password: Annotated[str, Header()] = "",
) -> PlainTextResponse:
    ip = client_ip(request)
    aesgcm = key_for(vin, x_password, ip)
    path = (LOG_DIR / name).resolve()
    inside = path.parent == LOG_DIR.resolve() and path.is_file()
    lines = decrypt_file(aesgcm, path) if inside else None
    if lines is None:
        deny(ip)       # missing, someone else's or altered: same answer, no hints
    return PlainTextResponse("\n".join(lines) + "\n", headers={
        "Content-Disposition": f'attachment; filename="{name}_decrypted.log"'})


if WEB_DIR.is_dir():   # mounted last so the API routes above take priority
    app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")

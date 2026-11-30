"""Download service: VIN + password in, decrypted CAN logs out.

The server stores only encrypted logs (the format written by encrypt_log.py),
one folder per VIN:  DATA_DIR/<VIN>/<name>.txt

A user submits VIN + password. The server derives the key (encrypt_log.derive_key)
and proves it by decrypting that VIN's first log. On success the derived key is
kept server-side for a few minutes behind a random, HttpOnly session cookie, so
the user can pick and download files without retyping the password. The key and
password are never logged, never sent back to the browser, and never put in a URL.

Run:  python server/download_app.py
Env:  PORT (default 4106), DATA_DIR, TLS_CERT and TLS_KEY (HTTPS when both set)
"""
import os
import re
import secrets
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, Response, abort, make_response, redirect, render_template, request, url_for

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from decrypt_log import decrypt, reassemble  # noqa: E402  (Jon's code)
from encrypt_log import PW_MAX, PW_MIN, VIN_RE, derive_key  # noqa: E402

SESSION_TTL = 300          # seconds a successful login stays valid
MAX_FAILS = 5              # failed attempts per client ...
FAIL_WINDOW = 300          # ... per this many seconds
COOKIE = "st_session"
FILE_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}\.txt")
GENERIC = "Invalid VIN or password."

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 4 * 1024          # a login form is tiny
DATA_DIR = Path(os.environ.get("DATA_DIR", Path(__file__).resolve().parent / "data"))

_sessions = {}   # token -> (vin, key, expires_at). In memory only; gone on restart.
_fails = {}      # client ip -> [timestamps of recent failures]


class LogError(Exception):
    """Any reason a stored log cannot be read: bad key, tampering, bad format."""


def decrypt_log_file(path, key):
    """Decrypt one stored log. Returns a list of candump lines or raises LogError.

    Jon's reassemble() calls sys.exit on a malformed log, so SystemExit is
    caught here and turned into an ordinary error the web layer can handle.
    """
    aesgcm, out = AESGCM(key), []
    try:
        with open(path) as f:
            for chan, blob in reassemble(f):
                can_id, data = decrypt(aesgcm, blob)
                width = 8 if can_id > 0x7FF else 3
                out.append(f"{chan} {can_id:0{width}X}#{data.hex().upper()}")
    except (InvalidTag, ValueError, SystemExit, OSError) as e:
        raise LogError(type(e).__name__) from None
    return out


def logs_for(vin):
    folder = DATA_DIR / vin
    return sorted(p for p in folder.glob("*.txt") if FILE_RE.fullmatch(p.name)) if folder.is_dir() else []


def check_login(vin, password):
    """Return the derived key if VIN + password open this VIN's logs, else None."""
    key = derive_key(vin, password)          # always run the KDF: same timing for unknown VINs
    files = logs_for(vin)
    if not files:
        return None
    try:
        decrypt_log_file(files[0], key)
    except LogError:
        return None
    return key


def too_many_failures(ip):
    now = time.time()
    recent = [t for t in _fails.get(ip, []) if now - t < FAIL_WINDOW]
    _fails[ip] = recent
    return len(recent) >= MAX_FAILS


def current_session():
    token = request.cookies.get(COOKIE, "")
    entry = _sessions.get(token)
    if not entry or entry[2] < time.time():
        _sessions.pop(token, None)
        return None, None
    return entry[0], entry[1]


@app.after_request
def security_headers(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; form-action 'self'; frame-ancestors 'none'"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.get("/")
def index():
    vin, _ = current_session()
    if vin:
        return redirect(url_for("files"))
    return render_template("login.html", error=None)


@app.post("/login")
def login():
    ip = request.remote_addr or "?"
    if too_many_failures(ip):
        return render_template("login.html", error="Too many attempts. Try again in a few minutes."), 429

    vin = request.form.get("vin", "").strip().upper()
    password = request.form.get("password", "")
    key = None
    if VIN_RE.fullmatch(vin) and PW_MIN <= len(password) <= PW_MAX:
        key = check_login(vin, password)
    if key is None:
        _fails.setdefault(ip, []).append(time.time())
        app.logger.info("login failed from %s", ip)          # never the VIN's password
        return render_template("login.html", error=GENERIC), 401

    token = secrets.token_urlsafe(32)
    _sessions[token] = (vin, key, time.time() + SESSION_TTL)
    resp = make_response(redirect(url_for("files")))
    resp.set_cookie(COOKIE, token, max_age=SESSION_TTL, httponly=True,
                    secure=request.is_secure, samesite="Strict")
    return resp


@app.get("/files")
def files():
    vin, _ = current_session()
    if not vin:
        return redirect(url_for("index"))
    return render_template("files.html", vin=vin, logs=[p.name for p in logs_for(vin)])


@app.post("/download/<name>")
def download(name):
    vin, key = current_session()
    if not vin:
        abort(401)
    if not FILE_RE.fullmatch(name) or not (DATA_DIR / vin / name).is_file():
        abort(404)
    try:
        lines = decrypt_log_file(DATA_DIR / vin / name, key)
    except LogError:
        return render_template("files.html", vin=vin, logs=[p.name for p in logs_for(vin)],
                               error=f"{name} could not be decrypted; it may have been altered."), 409
    out_name = name.removesuffix(".txt") + "_decrypted.log"
    return Response("\n".join(lines) + "\n", mimetype="text/plain",
                    headers={"Content-Disposition": f'attachment; filename="{out_name}"'})


@app.post("/logout")
def logout():
    _sessions.pop(request.cookies.get(COOKIE, ""), None)
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie(COOKIE)
    return resp


@app.errorhandler(401)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def plain_error(e):
    code = getattr(e, "code", 500)
    return render_template("error.html", code=code), code


if __name__ == "__main__":
    cert, key_file = os.environ.get("TLS_CERT"), os.environ.get("TLS_KEY")
    ssl = (cert, key_file) if cert and key_file else None
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 4106)), ssl_context=ssl, debug=False)

"""HTTP API that finds the encrypted logs a VIN and password unlock.

The server keeps logs written by encrypt_log.py in encrypted_logs/ next to
this script, where that script saves them. GET /files derives the AES key from the
VIN and password, tries it on every file there, and lists the files that
decrypt perfectly: every line is a frame, the ISO-TP stream is intact, and
every AES-GCM tag verifies. A file that fails anywhere is left out, so being
listed proves the caller holds that file's VIN and password.

The password goes in the X-Password header rather than the URL, so it stays
out of access logs.

Run:  uvicorn api:app
Call: curl -H "X-Password: PASSWORD" "http://127.0.0.1:8000/files?vin=VIN"
"""
from typing import Annotated

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Header, HTTPException, Query

from encrypt_log import (LINE_RE, LOG_DIR, NONCE_LEN, PW_MAX, PW_MIN, RX_ID,
                         TX_ID, VIN_RE, derive_key)

app = FastAPI(title="Secure telemetry")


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


def decrypts(aesgcm, path):
    """True if the file holds at least one message and every one decrypts."""
    try:
        count = 0
        for blob in isotp_messages(path.read_text(encoding="ascii")):
            frame = aesgcm.decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], None)
            if len(frame) < 5 or len(frame) != 5 + frame[4]:  # id(4) dlc(1) data
                return False
            count += 1
        return count > 0
    except (OSError, ValueError, InvalidTag):  # ValueError covers bad text too
        return False


@app.get("/files")
def list_files(
    vin: Annotated[str, Query(description="17 characters, A-Z (no I, O, Q) and 0-9")],
    x_password: Annotated[str, Header(min_length=PW_MIN, max_length=PW_MAX)],
) -> dict[str, list[str]]:
    vin = vin.upper()
    if not VIN_RE.fullmatch(vin):
        raise HTTPException(422, "VIN must be 17 characters, A-Z (no I, O, Q) and 0-9.")
    aesgcm = AESGCM(derive_key(vin, x_password))
    paths = sorted(p for p in LOG_DIR.iterdir() if p.is_file()) if LOG_DIR.is_dir() else []
    return {"files": [p.name for p in paths if decrypts(aesgcm, p)]}

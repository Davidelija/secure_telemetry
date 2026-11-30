"""Shared core: the encrypted log format, ISO-TP framing and the CAN allowlist.

Every other part (vehicle_agent.py, encrypt_log.py, decrypt_log.py, ingest.py,
api.py) uses this module, so the format is defined in exactly one place.

Key
    AES-256 key = PBKDF2-HMAC-SHA256(password, salt=VIN, 600,000 iterations).
    Anyone with the VIN and password can decrypt; the server never stores either.

Log format, version 2 (one log = one upload = one ISO-TP "session")
    message 0      header  plaintext "STL2" || session_id (16 random bytes)
    message 1..n   frame   plaintext timestamp(f64) || can_id(u32) || flags(u8) || dlc(u8) || data
    message n+1    end     plaintext "END" || n (u32)

    Every message is AES-256-GCM with a fresh random 12-byte nonce and is sent
    as nonce || ciphertext || tag. Each message's associated data (AAD) is
        VIN (17 bytes) || session_id (16 bytes, zeros for the header) || index (u32)
    so a message only decrypts in its own log, at its own position, for its own
    VIN. Duplicating, reordering, deleting, truncating or splicing messages
    between logs all make the GCM tag fail. Version 1 (Jon's first format) had
    no AAD and could not detect any of those.

Wire format
    Each message is sent over ISO-TP (ISO 15765-2, classic CAN, 8-byte frames,
    normal 11-bit addressing, tx 0x700 / rx 0x708, 0x00 padding). A stored log
    is the text of those frames, one "can1 ID#DATA" line each, including the
    receiver's flow control frames.
"""
import hashlib
import os
import re
import struct
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VIN_RE = re.compile(r"[A-HJ-NPR-Z0-9]{17}")
PW_MIN, PW_MAX = 12, 20
KDF_ITERATIONS = 600_000
NONCE_LEN = 12
TX_ID, RX_ID = 0x700, 0x708
PAD = 0x00
CHANNEL = "can1"
MAX_ISOTP = 4095                       # classic ISO-TP message limit
LOG_DIR = Path(os.environ.get("LOG_DIR", Path(__file__).resolve().parent / "encrypted_logs"))

MAGIC, END = b"STL2", b"END"
SESSION_LEN = 16
_FRAME_HEAD = struct.Struct(">dIBB")   # timestamp, can_id, flags, dlc
FLAG_EXTENDED = 0x01

# Optional allowlist (vehicle_agent.py --allowlist). By default every frame is
# sent so the decrypted download can be compared with the original log. With
# the allowlist on, everything else, including request/diagnostic traffic such
# as PGN EA00 (18EAFF31), is dropped at the node and never stored.
ALLOWED_IDS = {
    0x0CF00400: "EEC1 engine speed",
    0x0CF00300: "EEC2 accelerator pedal",
    0x18FEF100: "CCVS wheel-based vehicle speed",
    0x18FEE000: "VD vehicle distance",
}

# Optional "(timestamp)" prefix, then channel and ID#data.
LINE_RE = re.compile(r"(?:\((\d+(?:\.\d+)?)\)\s+)?(\S+)\s+([0-9A-Fa-f]{1,8})#([0-9A-Fa-f]*)")


class LogError(ValueError):
    """A log that is malformed, altered, or not openable with this key."""


# ---------- key ----------

def derive_key(vin: str, password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), vin.encode(), KDF_ITERATIONS, dklen=32)


def check_vin_password(vin: str, password: str) -> bool:
    return bool(VIN_RE.fullmatch(vin)) and PW_MIN <= len(password) <= PW_MAX


# ---------- reading plain candump ----------

def read_candump(text: str):
    """Yield (timestamp, can_id, extended, data) for each frame line in a candump log."""
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        m = LINE_RE.fullmatch(line)
        if not m or len(m[4]) % 2 or len(m[4]) > 16:
            raise LogError(f"line {n} is not a CAN frame")
        id_text = m[3]
        yield float(m[1] or 0.0), int(id_text, 16), len(id_text) > 3, bytes.fromhex(m[4])


def allowed(can_id: int) -> bool:
    return can_id in ALLOWED_IDS


# ---------- encryption (format v2) ----------

def _aad(vin: str, session: bytes, index: int) -> bytes:
    return vin.encode() + session + index.to_bytes(4, "big")


def _seal(aesgcm, plaintext, aad):
    nonce = os.urandom(NONCE_LEN)
    return nonce + aesgcm.encrypt(nonce, plaintext, aad)


def _open(aesgcm, blob, aad):
    if len(blob) < NONCE_LEN + 16:
        raise LogError("message too short")
    try:
        return aesgcm.decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except InvalidTag:
        raise LogError("message failed authentication") from None


def seal_log(key: bytes, vin: str, frames) -> list[bytes]:
    """Encrypt frames [(timestamp, can_id, extended, data), ...] into log messages."""
    aesgcm, session = AESGCM(key), os.urandom(SESSION_LEN)
    blobs = [_seal(aesgcm, MAGIC + session, _aad(vin, bytes(SESSION_LEN), 0))]
    for ts, can_id, extended, data in frames:
        if len(data) > 8:
            raise LogError("CAN data longer than 8 bytes")
        plain = _FRAME_HEAD.pack(ts, can_id, FLAG_EXTENDED if extended else 0, len(data)) + data
        blobs.append(_seal(aesgcm, plain, _aad(vin, session, len(blobs))))
    blobs.append(_seal(aesgcm, END + (len(blobs) - 1).to_bytes(4, "big"), _aad(vin, session, len(blobs))))
    return blobs


def open_log(key: bytes, vin: str, blobs) -> list[tuple]:
    """Decrypt and verify a whole log. Returns frames or raises LogError."""
    blobs = list(blobs)
    if len(blobs) < 2:
        raise LogError("log has no header and end message")
    aesgcm = AESGCM(key)
    head = _open(aesgcm, blobs[0], _aad(vin, bytes(SESSION_LEN), 0))
    if len(head) != len(MAGIC) + SESSION_LEN or not head.startswith(MAGIC):
        raise LogError("not a version 2 log")
    session = head[len(MAGIC):]
    frames = []
    for i, blob in enumerate(blobs[1:-1], 1):
        plain = _open(aesgcm, blob, _aad(vin, session, i))
        if len(plain) < _FRAME_HEAD.size:
            raise LogError("frame message too short")
        ts, can_id, flags, dlc = _FRAME_HEAD.unpack_from(plain)
        data = plain[_FRAME_HEAD.size:]
        if dlc > 8 or len(data) != dlc:
            raise LogError("frame length mismatch")
        frames.append((ts, can_id, bool(flags & FLAG_EXTENDED), data))
    end = _open(aesgcm, blobs[-1], _aad(vin, session, len(blobs) - 1))
    if end != END + len(frames).to_bytes(4, "big"):
        raise LogError("end message missing or count wrong")
    return frames


def format_frame(ts, can_id, extended, data, channel=CHANNEL) -> str:
    width = 8 if extended else 3
    return f"({ts:.6f}) {channel} {can_id:0{width}X}#{data.hex().upper()}"


# ---------- ISO-TP ----------

def _pad(b):
    return b + bytes([PAD]) * (8 - len(b))


def isotp_frames(payload: bytes):
    """Return [(can_id, data), ...] for sending payload over ISO-TP, with flow control."""
    n = len(payload)
    if n <= 7:
        return [(TX_ID, _pad(bytes([n]) + payload))]
    if n > MAX_ISOTP:
        raise LogError("payload too long for classic ISO-TP")
    frames = [(TX_ID, bytes([0x10 | (n >> 8), n & 0xFF]) + payload[:6])]
    frames.append((RX_ID, _pad(bytes([0x30, 0x00, 0x00]))))   # FC: CTS, BS=0, STmin=0
    seq, pos = 1, 6
    while pos < n:
        frames.append((TX_ID, _pad(bytes([0x20 | seq]) + payload[pos:pos + 7])))
        seq = (seq + 1) & 0x0F
        pos += 7
    return frames


def wire_text(blobs) -> str:
    """The stored-log text for messages sent over ISO-TP (used when no real bus is recorded)."""
    lines = [f"{CHANNEL} {fid:03X}#{fdata.hex().upper()}" for b in blobs for fid, fdata in isotp_frames(b)]
    return "\n".join(lines) + "\n"


def isotp_messages(text: str):
    """Yield each ISO-TP payload sent on TX_ID in a stored log.

    Strict: any line that is not an 8-byte frame on TX_ID or RX_ID, any
    out-of-place or out-of-sequence frame, and a log that ends mid-message all
    raise LogError. (Jon's parser, moved here from api.py.)
    """
    buf, need, seq = b"", 0, 0
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        m = LINE_RE.fullmatch(line)
        if not m or len(m[4]) != 16:
            raise LogError("not an 8-byte frame")
        can_id, data = int(m[3], 16), bytes.fromhex(m[4])
        if can_id == RX_ID:                            # flow control
            continue
        if can_id != TX_ID:
            raise LogError("unexpected CAN ID")
        kind, low = data[0] >> 4, data[0] & 0x0F
        if kind == 0 and not need and 1 <= low <= 7:   # single frame
            yield data[1:1 + low]
        elif kind == 1 and not need:                   # first frame
            need = (low << 8) | data[1]
            if need <= 7:
                raise LogError("first frame for a short message")
            buf, seq = data[2:], 1
        elif kind == 2 and need and low == seq:        # consecutive frame
            buf += data[1:]
            seq = (seq + 1) & 0x0F
        else:
            raise LogError("ISO-TP frame out of place")
        if need and len(buf) >= need:
            yield buf[:need]
            buf, need = b"", 0
    if need:
        raise LogError("log ends mid-message")


def decrypt_stored_log(key: bytes, vin: str, text: str) -> list[str]:
    """Stored log text -> decrypted candump lines. Raises LogError."""
    return [format_frame(*f) for f in open_log(key, vin, isotp_messages(text))]

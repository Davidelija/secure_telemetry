"""Encrypt a candump log and write the frames it would produce on the bus.

Each original frame is encrypted the way 549.py does it: AES-256-GCM over
struct.pack(">IB{dlc}s", id, dlc, data) with a random 12-byte nonce, so the
blob is nonce || ciphertext || tag. Each blob is then sent over ISO-TP
(ISO 15765-2, classic CAN, 8-byte frames, normal 11-bit addressing,
tx 0x700 / rx 0x708, 0x00 padding, STmin 0, block size 0). The output lists
every frame on the wire as "channel ID#data" (no timestamps), including the
receiver's flow control.

The AES key is derived from the VIN and password with PBKDF2-HMAC-SHA256
(VIN as salt), so the same VIN + password decrypts the log; no key file.

The output is saved in encrypted_logs/ next to this script, which is where
api.py looks for logs. It is named by the UTC time it was saved, ISO 8601 to
the second with no extension, e.g. 20261129T183005Z. That is ISO's basic
format; the extended one (2026-11-29T18:30:05Z) has colons, which Windows
file names can't contain. An existing log is never overwritten.

Usage: python encrypt_log.py VIN PASSWORD input
  VIN       17 characters, letters A-Z (no I, O, Q) and digits
  PASSWORD  12-20 characters
  input     plain candump log, e.g. log.txt
"""
import hashlib
import os
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VIN_RE = re.compile(r"[A-HJ-NPR-Z0-9]{17}")
PW_MIN, PW_MAX = 12, 20
KDF_ITERATIONS = 600_000
NONCE_LEN = 12
TX_ID, RX_ID = 0x700, 0x708
PAD = 0x00
CHANNEL = "can1"
LOG_DIR = Path(__file__).resolve().parent / "encrypted_logs"

# Optional "(timestamp)" prefix, then channel and ID#data. Input timestamps
# are accepted but ignored; output logs have none.
LINE_RE = re.compile(r"(?:\((\d+\.\d+)\)\s+)?(\S+)\s+([0-9A-Fa-f]+)#([0-9A-Fa-f]*)")


def encrypt(aesgcm, can_id, data):
    frame = struct.pack(f">IB{len(data)}s", can_id, len(data), data)
    nonce = os.urandom(NONCE_LEN)
    return nonce + aesgcm.encrypt(nonce, frame, None)


def pad(b):
    return b + bytes([PAD]) * (8 - len(b))


def isotp_frames(payload):
    """Return a list of (can_id, data) for sending payload over ISO-TP."""
    n = len(payload)
    if n <= 7:
        return [(TX_ID, pad(bytes([n]) + payload))]
    if n > 4095:
        raise ValueError("payload too long for classic ISO-TP")
    frames = [(TX_ID, bytes([0x10 | (n >> 8), n & 0xFF]) + payload[:6])]
    frames.append((RX_ID, pad(bytes([0x30, 0x00, 0x00]))))  # FC: CTS, BS=0, STmin=0
    seq, pos = 1, 6
    while pos < n:
        frames.append((TX_ID, pad(bytes([0x20 | seq]) + payload[pos:pos + 7])))
        seq = (seq + 1) & 0x0F
        pos += 7
    return frames


def derive_key(vin, password):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), vin.encode(),
                               KDF_ITERATIONS, dklen=32)


def parse_args(argv, doc, min_files, max_files):
    """Check VIN and PASSWORD; return them and the file arguments after them."""
    files = argv[3:]
    if len(argv) < 3 or not min_files <= len(files) <= max_files:
        sys.exit("Usage:" + doc.split("Usage:")[1].rstrip())
    vin, password = argv[1].upper(), argv[2]
    if not VIN_RE.fullmatch(vin):
        sys.exit("Error: VIN must be 17 characters, A-Z (no I, O, Q) and 0-9.")
    if not PW_MIN <= len(password) <= PW_MAX:
        sys.exit(f"Error: password must be {PW_MIN}-{PW_MAX} characters "
                 f"(got {len(password)}).")
    return vin, password, files


def main():
    vin, password, (src,) = parse_args(sys.argv, __doc__, 1, 1)
    aesgcm = AESGCM(derive_key(vin, password))

    out, count = [], 0
    with open(src) as f:
        for line in f:
            m = LINE_RE.match(line.strip())
            if not m:
                continue
            can_id, data = int(m[3], 16), bytes.fromhex(m[4])
            for fid, fdata in isotp_frames(encrypt(aesgcm, can_id, data)):
                out.append(f"{CHANNEL} {fid:03X}#{fdata.hex().upper()}")
            count += 1

    LOG_DIR.mkdir(exist_ok=True)
    dst = LOG_DIR / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    try:
        with open(dst, "x", newline="\n") as f:  # "x": never overwrite a log
            f.write("\n".join(out) + "\n")
    except FileExistsError:
        sys.exit(f"Error: {dst} already exists. Wait a second and run again.")
    print(f"{count} messages -> {len(out)} frames in {dst} (VIN {vin})")


if __name__ == "__main__":
    main()

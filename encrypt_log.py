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
api.py looks for logs.

Usage: python encrypt_log.py VIN PASSWORD [input] [output]
  VIN       17 characters, letters A-Z (no I, O, Q) and digits
  PASSWORD  12-20 characters
  input     plain candump log (default log.txt)
  output    file name in encrypted_logs/ (default log_encrypted.txt)
"""
import hashlib
import os
import re
import struct
import sys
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


def parse_args(argv):
    if len(argv) < 3:
        sys.exit("Usage:" + __doc__.split("Usage:")[1].rstrip())
    vin, password = argv[1].upper(), argv[2]
    if not VIN_RE.fullmatch(vin):
        sys.exit("Error: VIN must be 17 characters, A-Z (no I, O, Q) and 0-9.")
    if not PW_MIN <= len(password) <= PW_MAX:
        sys.exit(f"Error: password must be {PW_MIN}-{PW_MAX} characters "
                 f"(got {len(password)}).")
    src = argv[3] if len(argv) > 3 else "log.txt"
    dst = argv[4] if len(argv) > 4 else "log_encrypted.txt"
    return vin, password, src, dst


def main():
    vin, password, src, dst = parse_args(sys.argv)
    dst = LOG_DIR / dst
    dst.parent.mkdir(parents=True, exist_ok=True)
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

    with open(dst, "w", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print(f"{count} messages -> {len(out)} frames in {dst} (VIN {vin})")


if __name__ == "__main__":
    main()

"""Decrypt a log written by encrypt_log.py back into a plain candump log.

Reassembles the ISO-TP messages sent on 0x700 (flow control on 0x708 is
skipped), rebuilds the AES key from the VIN and password, and decrypts each
message back to its original CAN frame, written as "channel ID#data"
(no timestamps).

Usage: python decrypt_log.py VIN PASSWORD [input] [output]
  VIN       17 characters, letters A-Z (no I, O, Q) and digits
  PASSWORD  12-20 characters
  input     file name in encrypted_logs/ (default log_encrypted.txt)
  output    plain candump log (default log_decrypted.txt)
"""
import struct
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encrypt_log import LOG_DIR, NONCE_LEN, TX_ID, LINE_RE, derive_key, parse_args


def reassemble(lines):
    """Yield (channel, payload) for each complete ISO-TP message."""
    buf, need, chan, seq = b"", 0, None, 0
    for n, line in enumerate(lines, 1):
        m = LINE_RE.match(line.strip())
        if not m or int(m[3], 16) != TX_ID:
            continue
        data = bytes.fromhex(m[4])
        kind = data[0] >> 4
        if kind == 0:                                  # single frame
            yield m[2], data[1:1 + (data[0] & 0x0F)]
        elif kind == 1:                                # first frame
            need = ((data[0] & 0x0F) << 8) | data[1]
            buf, chan, seq = data[2:], m[2], 1
        elif kind == 2 and need:                       # consecutive frame
            if data[0] & 0x0F != seq:
                sys.exit(f"Error: line {n}: ISO-TP sequence {data[0] & 0x0F}, expected {seq}.")
            buf += data[1:]
            seq = (seq + 1) & 0x0F
        if need and len(buf) >= need:
            yield chan, buf[:need]
            buf, need = b"", 0
    if need:
        sys.exit("Error: log ends in the middle of an ISO-TP message.")


def decrypt(aesgcm, blob):
    frame = aesgcm.decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], None)
    can_id, dlc = struct.unpack_from(">IB", frame)
    return can_id, frame[5:5 + dlc]


def main():
    argv = sys.argv[:]
    if len(argv) <= 3:
        argv[3:] = ["log_encrypted.txt"]
    if len(argv) <= 4:
        argv[4:] = ["log_decrypted.txt"]
    vin, password, src, dst = parse_args(argv)
    src = LOG_DIR / src
    aesgcm = AESGCM(derive_key(vin, password))

    out = []
    with open(src) as f:
        for i, (chan, blob) in enumerate(reassemble(f), 1):
            try:
                can_id, data = decrypt(aesgcm, blob)
            except InvalidTag:
                sys.exit(f"Error: message {i} failed to decrypt. Wrong VIN or "
                         "password, or the log was altered.")
            width = 8 if can_id > 0x7FF else 3
            out.append(f"{chan} {can_id:0{width}X}#{data.hex().upper()}")

    with open(dst, "w", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print(f"{len(out)} messages decrypted to {dst}")


if __name__ == "__main__":
    main()

"""Encrypt a candump log offline into a stored log (format v2, see securelog.py).

This does what the vehicle agent does, without a CAN bus or an upload:
the frames are encrypted with AES-256-GCM under a key derived from the
VIN and password, wrapped in a header and end message, framed as ISO-TP, and
saved in encrypted_logs/ named by UTC time (e.g. 20261129T183005Z). An
existing log is never overwritten.

Usage: python encrypt_log.py VIN PASSWORD input [--allowlist]
  VIN       17 characters, letters A-Z (no I, O, Q) and digits
  PASSWORD  12-20 characters, or "-" to be asked without echo (keeps it out of
            shell history)
  input     plain candump log, e.g. logs/log.txt
  --allowlist  keep only the allowlisted CAN IDs (default: every frame)
"""
import getpass
import sys
from datetime import datetime, timezone

from securelog import (LOG_DIR, LogError, allowed, check_vin_password, derive_key,
                       read_candump, seal_log, wire_text)


def parse_args(argv, doc, min_files, max_files):
    """Check VIN and PASSWORD; return them and the file arguments after them."""
    args = [a for a in argv[1:] if not a.startswith("--")]
    files = args[2:]
    if len(args) < 2 or not min_files <= len(files) <= max_files:
        sys.exit("Usage:" + doc.split("Usage:")[1].rstrip())
    vin, password = args[0].upper(), args[1]
    if password == "-":
        password = getpass.getpass("Password: ")
    if not check_vin_password(vin, password):
        sys.exit("Error: VIN must be 17 characters (A-Z without I, O, Q, and 0-9) "
                 "and the password 12-20 characters.")
    return vin, password, files


def main():
    vin, password, (src,) = parse_args(sys.argv, __doc__, 1, 1)
    only_allowed = "--allowlist" in sys.argv
    try:
        with open(src) as f:
            frames = list(read_candump(f.read()))
    except (OSError, LogError) as e:
        sys.exit(f"Error: cannot read {src}: {e}")
    kept = [fr for fr in frames if not only_allowed or allowed(fr[1])]

    LOG_DIR.mkdir(exist_ok=True)
    dst = LOG_DIR / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    try:
        with open(dst, "x", newline="\n") as f:      # "x": never overwrite a log
            f.write(wire_text(seal_log(derive_key(vin, password), vin, kept)))
    except FileExistsError:
        sys.exit(f"Error: {dst} already exists. Wait a second and run again.")
    print(f"{len(frames)} frames read, {len(kept)} kept, {len(frames) - len(kept)} "
          f"dropped -> {dst} (VIN {vin})")


if __name__ == "__main__":
    main()

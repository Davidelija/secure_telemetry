"""Decrypt a stored log back into a plain candump log (with timestamps).

Usage: python decrypt_log.py VIN PASSWORD input [output]
  VIN       17 characters, letters A-Z (no I, O, Q) and digits
  PASSWORD  12-20 characters, or "-" to be asked without echo
  input     a file name in encrypted_logs/, e.g. 20261129T183005Z,
            or a path to the file, e.g. encrypted_logs\\20261129T183005Z
  output    plain candump log (default log_decrypted.txt)
"""
import sys
from pathlib import Path

from encrypt_log import parse_args
from securelog import LOG_DIR, LogError, decrypt_stored_log, derive_key


def main():
    vin, password, files = parse_args(sys.argv, __doc__, 1, 2)
    src = Path(files[0])
    if src.parent == Path("."):            # a bare name lives in encrypted_logs/
        src = LOG_DIR / src
    if not src.is_file():
        sys.exit(f"Error: {src} not found.")
    dst = files[1] if len(files) > 1 else "log_decrypted.txt"
    try:
        lines = decrypt_stored_log(derive_key(vin, password), vin, src.read_text(encoding="ascii"))
    except (LogError, UnicodeDecodeError):
        sys.exit("Error: the log could not be opened. Wrong VIN or password, "
                 "or the log was altered.")
    with open(dst, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(f"{len(lines)} frames decrypted to {dst}")


if __name__ == "__main__":
    main()

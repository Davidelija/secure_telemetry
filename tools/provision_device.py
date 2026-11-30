"""Register a vehicle agent with the ingest service and print its upload token.

Usage: python tools/provision_device.py VIN

Run this on the server. It makes a 256-bit random token, stores only its
SHA-256 (with the VIN) in instance/devices.json, and prints the token once.
Give the token to the vehicle agent as the DEVICE_TOKEN environment variable.
It cannot be shown again; provision a new one if it is lost.
"""
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ingest import INSTANCE_DIR, token_hash  # noqa: E402
from securelog import VIN_RE  # noqa: E402


def main():
    if len(sys.argv) != 2 or not VIN_RE.fullmatch(sys.argv[1].upper()):
        sys.exit("Usage: python tools/provision_device.py VIN   (17 characters, no I, O, Q)")
    vin = sys.argv[1].upper()
    token = secrets.token_urlsafe(32)
    INSTANCE_DIR.mkdir(exist_ok=True)
    path = INSTANCE_DIR / "devices.json"
    devices = json.loads(path.read_text()) if path.is_file() else {}
    devices[token_hash(token)] = {"vin": vin, "created": datetime.now(timezone.utc).isoformat()}
    path.write_text(json.dumps(devices, indent=2) + "\n")
    path.chmod(0o600)
    print(f"Device registered for VIN {vin}.")
    print("Upload token (shown once, store it outside the repo):")
    print(token)


if __name__ == "__main__":
    main()

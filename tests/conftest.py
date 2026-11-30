"""Shared fixtures. Each test gets empty, temporary log and instance folders."""
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import api  # noqa: E402
import ingest  # noqa: E402
import securelog  # noqa: E402
from securelog import derive_key, read_candump, seal_log, wire_text  # noqa: E402

VIN, PASSWORD = "1HGCM82633A004352", "correcthorse12"
OTHER_VIN, OTHER_PASSWORD = "2T1BURHE0JC034461", "otherpassword1"
SAMPLE = ROOT / "logs" / "log.txt"


def sample_frames(only_allowed=False):
    frames = list(read_candump(SAMPLE.read_text()))
    return [f for f in frames if not only_allowed or securelog.allowed(f[1])]


def stored_text(vin=VIN, password=PASSWORD, frames=None):
    """A stored log, as the ingest service would save it."""
    return wire_text(seal_log(derive_key(vin, password), vin, sample_frames() if frames is None else frames))


@pytest.fixture()
def dirs(tmp_path, monkeypatch):
    logs, inst = tmp_path / "encrypted_logs", tmp_path / "instance"
    logs.mkdir()
    monkeypatch.setattr(securelog, "LOG_DIR", logs)
    monkeypatch.setattr(ingest, "INSTANCE_DIR", inst)
    api.limiter.clear()
    ingest.limiter.clear()
    return logs, inst


@pytest.fixture()
def api_client(dirs):
    return TestClient(api.app)


@pytest.fixture()
def ingest_client(dirs):
    return TestClient(ingest.app)


@pytest.fixture()
def device_token(dirs, monkeypatch):
    """Register a device the way tools/provision_device.py does; return its token."""
    import json
    import secrets
    _, inst = dirs
    inst.mkdir(exist_ok=True)
    token = secrets.token_urlsafe(32)
    (inst / "devices.json").write_text(json.dumps({ingest.token_hash(token): {"vin": VIN}}))
    return token


def get(client, path, vin=VIN, password=PASSWORD):
    headers = {"X-Password": password} if password is not None else {}
    return client.get(path, params={"vin": vin}, headers=headers)

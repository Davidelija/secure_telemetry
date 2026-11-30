"""Tests for the download service: happy path and every denial it is responsible for."""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "server"))

VIN = "1HGCM82633A004352"
OTHER_VIN = "2T1BURHE0JC034461"
PASSWORD = "correcthorse12"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    for vin, pw in [(VIN, PASSWORD), (OTHER_VIN, "otherpassword1")]:
        (tmp_path / vin).mkdir()
        subprocess.run([sys.executable, str(ROOT / "encrypt_log.py"), vin, pw,
                        str(ROOT / "log.txt"), str(tmp_path / vin / "trip1.txt")],
                       check=True, capture_output=True)
    import download_app
    monkeypatch.setattr(download_app, "DATA_DIR", tmp_path)
    download_app._sessions.clear()
    download_app._fails.clear()
    download_app.app.config["TESTING"] = True
    return download_app.app.test_client()


def login(client, vin=VIN, password=PASSWORD):
    return client.post("/login", data={"vin": vin, "password": password})


def test_correct_vin_and_password_lists_and_downloads(client):
    assert login(client).status_code == 302
    page = client.get("/files").get_data(as_text=True)
    assert "trip1.txt" in page
    resp = client.post("/download/trip1.txt")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert body.splitlines()[0] == "can1 18FEBF0B#80067D7D79777B79"
    assert len(body.splitlines()) == 32


def test_wrong_password_gets_generic_401(client):
    resp = login(client, password="wrongpassword1")
    assert resp.status_code == 401
    assert "Invalid VIN or password." in resp.get_data(as_text=True)


def test_unknown_vin_looks_identical_to_wrong_password(client):
    wrong_pw = login(client, password="wrongpassword1").get_data(as_text=True)
    unknown = login(client, vin="3VWFE21C04M000001").get_data(as_text=True)
    assert wrong_pw == unknown


def test_one_vins_password_cannot_open_another_vin(client):
    assert login(client, vin=OTHER_VIN, password=PASSWORD).status_code == 401


def test_download_without_session_is_denied(client):
    assert client.post("/download/trip1.txt").status_code == 401


def test_cannot_download_another_vins_file_or_escape_the_folder(client):
    login(client)
    assert client.post("/download/..%2F" + OTHER_VIN + "%2Ftrip1.txt").status_code == 404
    assert client.post("/download/notthere.txt").status_code == 404


def test_credentials_in_url_are_not_accepted(client):
    assert client.get(f"/login?vin={VIN}&password={PASSWORD}").status_code == 405


def test_tampered_log_is_reported_not_crashed(client, tmp_path):
    import download_app
    path = download_app.DATA_DIR / VIN / "trip2.txt"
    lines = (download_app.DATA_DIR / VIN / "trip1.txt").read_text().splitlines()
    last = lines[-1]
    lines[-1] = last[:-2] + ("00" if last[-2:] != "00" else "11")
    path.write_text("\n".join(lines) + "\n")
    login(client)
    resp = client.post("/download/trip2.txt")
    assert resp.status_code == 409
    assert "Traceback" not in resp.get_data(as_text=True)


def test_rate_limit_after_repeated_failures(client):
    for _ in range(5):
        login(client, password="wrongpassword1")
    assert login(client).status_code == 429


def test_logout_ends_the_session(client):
    login(client)
    client.post("/logout")
    assert client.post("/download/trip1.txt").status_code == 401


def test_password_is_never_in_responses_or_cookies(client):
    resp = login(client)
    assert PASSWORD not in resp.get_data(as_text=True)
    assert PASSWORD not in resp.headers.get("Set-Cookie", "")

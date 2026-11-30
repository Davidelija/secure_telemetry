"""Ingest service (ingest.py): accepting uploads and every denial it is responsible for."""
from conftest import stored_text


def post(client, body, token):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return client.post("/logs", content=body, headers=headers)


def test_registered_device_upload_is_stored_unchanged(ingest_client, device_token, dirs):
    body = stored_text()
    resp = post(ingest_client, body, device_token)
    assert resp.status_code == 201
    assert (dirs[0] / resp.json()["stored"]).read_text() == body


def test_no_token_is_401(ingest_client, device_token):
    assert post(ingest_client, stored_text(), None).status_code == 401


def test_unknown_token_is_401(ingest_client, device_token):
    assert post(ingest_client, stored_text(), "not-a-real-token").status_code == 401


def test_replayed_upload_is_409(ingest_client, device_token):
    body = stored_text()
    assert post(ingest_client, body, device_token).status_code == 201
    assert post(ingest_client, body, device_token).status_code == 409


def test_malformed_log_is_400_without_internals(ingest_client, device_token):
    for body in ["hello", "can1 700#1028", "can1 123#0102030405060708", "\xff\xfe"]:
        resp = post(ingest_client, body.encode("latin-1"), device_token)
        assert resp.status_code == 400 and "Traceback" not in resp.text


def test_oversize_log_is_413(ingest_client, device_token):
    assert post(ingest_client, b"x" * (512 * 1024 + 1), device_token).status_code == 413


def test_rate_limit_after_repeated_bad_tokens(ingest_client, device_token):
    for _ in range(5):
        post(ingest_client, stored_text(), "bad-token")
    assert post(ingest_client, stored_text(), device_token).status_code == 429


def test_token_is_never_echoed_or_stored_in_plain(ingest_client, device_token, dirs):
    resp = post(ingest_client, stored_text(), device_token)
    assert device_token not in resp.text
    assert device_token not in (dirs[1] / "devices.json").read_text()

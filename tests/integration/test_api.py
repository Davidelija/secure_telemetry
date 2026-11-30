"""Download service (api.py): happy path and every denial it is responsible for."""
from conftest import OTHER_PASSWORD, OTHER_VIN, PASSWORD, VIN, get, sample_frames, stored_text
from securelog import format_frame


def put(dirs, name, text):
    (dirs[0] / name).write_text(text)


def test_lists_only_the_logs_this_vin_and_password_open(api_client, dirs):
    put(dirs, "mine", stored_text())
    put(dirs, "theirs", stored_text(OTHER_VIN, OTHER_PASSWORD))
    resp = get(api_client, "/files")
    assert resp.status_code == 200
    assert resp.json() == {"vin": VIN, "files": ["mine"]}


def test_download_returns_the_frames_with_timestamps(api_client, dirs):
    put(dirs, "mine", stored_text())
    resp = get(api_client, "/files/mine")
    assert resp.status_code == 200
    assert resp.text.splitlines() == [format_frame(*f) for f in sample_frames()]
    assert "attachment" in resp.headers["content-disposition"]


def test_encrypted_download_returns_the_stored_log_unchanged(api_client, dirs):
    text = stored_text()
    put(dirs, "mine", text)
    resp = get(api_client, "/files/mine/encrypted")
    assert resp.status_code == 200 and resp.text == text
    assert "_encrypted.txt" in resp.headers["content-disposition"]


def test_encrypted_download_needs_the_same_vin_and_password(api_client, dirs):
    put(dirs, "mine", stored_text())
    put(dirs, "theirs", stored_text(OTHER_VIN, OTHER_PASSWORD))
    assert get(api_client, "/files/mine/encrypted", password="wrongpassword1").status_code == 401
    assert get(api_client, "/files/theirs/encrypted").status_code == 401
    assert get(api_client, "/files/mine/encrypted", password=None).status_code == 401


def test_web_page_is_served_with_a_strict_policy(api_client):
    resp = api_client.get("/")
    assert resp.status_code == 200 and "Unlock logs" in resp.text
    assert "default-src 'self'" in resp.headers["content-security-policy"]


def test_wrong_password_is_401(api_client, dirs):
    put(dirs, "mine", stored_text())
    resp = get(api_client, "/files", password="wrongpassword1")
    assert (resp.status_code, resp.json()) == (401, {"detail": "Invalid VIN or password."})


def test_unknown_vin_looks_identical_to_wrong_password(api_client, dirs):
    put(dirs, "mine", stored_text())
    a = get(api_client, "/files", password="wrongpassword1")
    b = get(api_client, "/files", vin="3VWFE21C04M000001")
    assert (a.status_code, a.json()) == (b.status_code, b.json())


def test_one_vehicles_password_cannot_open_another_vehicle(api_client, dirs):
    put(dirs, "theirs", stored_text(OTHER_VIN, OTHER_PASSWORD))
    assert get(api_client, "/files", vin=OTHER_VIN, password=PASSWORD).status_code == 401
    assert get(api_client, "/files/theirs").status_code == 401


def test_missing_or_short_password_is_401(api_client, dirs):
    put(dirs, "mine", stored_text())
    assert get(api_client, "/files", password=None).status_code == 401
    assert get(api_client, "/files", password="short").status_code == 401


def test_bad_vin_is_422_with_a_plain_message(api_client):
    resp = get(api_client, "/files", vin="NOT-A-VIN")
    assert resp.status_code == 422 and "Traceback" not in resp.text


def test_altered_log_is_not_listed_and_not_downloadable(api_client, dirs):
    good = stored_text()
    lines = good.splitlines()
    lines[5] = lines[5][:-2] + ("00" if lines[5][-2:] != "00" else "11")
    put(dirs, "good", good)
    put(dirs, "altered", "\n".join(lines) + "\n")
    assert get(api_client, "/files").json()["files"] == ["good"]
    assert get(api_client, "/files/altered").status_code == 401


def test_rate_limit_after_repeated_failures(api_client, dirs):
    put(dirs, "mine", stored_text())
    for _ in range(5):
        get(api_client, "/files", password="wrongpassword1")
    assert get(api_client, "/files").status_code == 429


def test_password_never_appears_in_responses(api_client, dirs):
    put(dirs, "mine", stored_text())
    for resp in (get(api_client, "/files"), get(api_client, "/files/mine"),
                 get(api_client, "/files", password="wrongpassword1")):
        assert PASSWORD not in resp.text and "wrongpassword1" not in resp.text


def test_every_response_carries_a_request_id(api_client):
    assert len(api_client.get("/").headers["x-request-id"]) == 8


def test_api_docs_are_not_exposed(api_client):
    assert api_client.get("/docs").status_code == 404
    assert api_client.get("/openapi.json").status_code == 404

"""Regression tests: each one pins a bug we actually hit, so it cannot come back."""
import pytest

from conftest import PASSWORD, VIN, get, stored_text
from securelog import LogError, derive_key, isotp_messages, open_log, read_candump, seal_log


def test_r1_page_script_served_as_javascript_on_windows(api_client):
    """R1: Windows mapped .js to text/plain, the browser refused to run app.js
    (nosniff), and the Unlock button silently did nothing."""
    assert api_client.get("/app.js").headers["content-type"].startswith("text/javascript")
    assert api_client.get("/style.css").headers["content-type"].startswith("text/css")


def test_r2_replayed_message_inside_a_log_is_rejected():
    """R2: format v1 had no associated data, so a duplicated, reordered or
    deleted message still decrypted. Format v2 binds each message's position."""
    key = derive_key(VIN, PASSWORD)
    blobs = seal_log(key, VIN, list(read_candump("(1.0) can1 0CF00400#0102030405060708")))
    with pytest.raises(LogError):
        open_log(key, VIN, blobs[:2] + blobs[1:])


def test_r3_malformed_line_is_an_error_not_a_traceback():
    """R3: decrypt_log.py crashed with a ValueError traceback on '700#ABC'."""
    with pytest.raises(LogError):
        list(isotp_messages("can1 700#ABC"))


def test_r4_windows_line_endings_are_accepted(api_client, dirs):
    """R4: files edited on Windows have CRLF line endings; they must still open."""
    (dirs[0] / "crlf").write_text(stored_text().replace("\n", "\r\n"))
    assert get(api_client, "/files").json()["files"] == ["crlf"]
    assert list(read_candump("(1.0) can1 0CF00400#0102030405060708\r\n"))


def test_r5_password_in_the_url_is_never_accepted(api_client, dirs):
    """R5: credentials must travel in a header, not the URL (history, logs)."""
    (dirs[0] / "mine").write_text(stored_text())
    resp = api_client.get("/files", params={"vin": VIN, "password": PASSWORD})
    assert resp.status_code == 401


@pytest.mark.parametrize("path", ["/files/%2E%2E", "/files/%2E%2E%2Fapi.py", "/files/%2E%2E%5Capi.py"])
def test_r6_download_cannot_leave_the_log_folder(api_client, dirs, path):
    """R6: a crafted file name must not reach files outside encrypted_logs/."""
    resp = get(api_client, path)
    assert resp.status_code in (401, 404) and "import" not in resp.text

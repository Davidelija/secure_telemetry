"""The whole system: vehicle agent -> ISO-TP on a CAN bus -> ingest -> download API."""
from conftest import PASSWORD, SAMPLE, VIN, get, sample_frames
from securelog import format_frame
from vehicle_agent import record_trip


def upload(ingest_client, token, wire):
    resp = ingest_client.post("/logs", content=wire, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 201
    return resp.json()["stored"]


def original_lines():
    return [line.strip() for line in SAMPLE.read_text().splitlines() if line.strip()]


def test_every_frame_is_sent_and_the_download_matches_the_original_log(
        api_client, ingest_client, device_token):
    wire, stats = record_trip(VIN, PASSWORD, SAMPLE.read_text())
    assert stats["frames_on_bus"] == stats["kept"] == 32 and stats["dropped"] == {}
    name = upload(ingest_client, device_token, wire)

    assert get(api_client, "/files").json()["files"] == [name]
    assert get(api_client, f"/files/{name}").text.splitlines() == original_lines()


def test_encrypted_download_is_exactly_what_crossed_the_bus(api_client, ingest_client, device_token):
    wire, _ = record_trip(VIN, PASSWORD, SAMPLE.read_text())
    name = upload(ingest_client, device_token, wire)
    encrypted = get(api_client, f"/files/{name}/encrypted").text
    assert encrypted == wire
    assert "18FEBF0B" not in encrypted and "0CF00400" not in encrypted   # no CAN ID in the clear


def test_allowlist_option_drops_everything_else(api_client, ingest_client, device_token):
    wire, stats = record_trip(VIN, PASSWORD, SAMPLE.read_text(), allowlist=True)
    assert stats["kept"] == len(sample_frames(only_allowed=True)) == 14
    assert 0x18EAFF31 in stats["dropped"]                     # request PGN never leaves the car
    name = upload(ingest_client, device_token, wire)
    down = get(api_client, f"/files/{name}").text
    assert down.splitlines() == [format_frame(*f) for f in sample_frames(only_allowed=True)]
    assert "18EAFF31" not in down


def test_ingest_never_needs_the_password(ingest_client, device_token):
    wire, _ = record_trip(VIN, PASSWORD, SAMPLE.read_text())
    upload(ingest_client, device_token, wire)
    assert PASSWORD not in wire

"""The whole system: vehicle agent -> ISO-TP on a CAN bus -> ingest -> download API."""
from conftest import PASSWORD, SAMPLE, VIN, get, sample_frames
from securelog import format_frame
from vehicle_agent import record_trip


def test_trip_recorded_on_the_bus_uploads_and_downloads(api_client, ingest_client, device_token):
    wire, stats = record_trip(VIN, PASSWORD, SAMPLE.read_text())
    assert stats["frames_on_bus"] == 32 and stats["kept"] == len(sample_frames())
    assert 0x18EAFF31 in stats["dropped"]                     # request PGN never leaves the car

    up = ingest_client.post("/logs", content=wire, headers={"Authorization": f"Bearer {device_token}"})
    assert up.status_code == 201
    name = up.json()["stored"]

    assert get(api_client, "/files").json()["files"] == [name]
    down = get(api_client, f"/files/{name}")
    assert down.text.splitlines() == [format_frame(*f) for f in sample_frames()]
    assert "18EAFF31" not in down.text


def test_ingest_never_needs_the_password(ingest_client, device_token):
    wire, _ = record_trip(VIN, PASSWORD, SAMPLE.read_text())
    up = ingest_client.post("/logs", content=wire, headers={"Authorization": f"Bearer {device_token}"})
    assert up.status_code == 201
    assert PASSWORD not in wire

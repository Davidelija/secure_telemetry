"""Unit tests for securelog.py: the key, the log format, ISO-TP framing, the allowlist."""
import pytest

from conftest import OTHER_VIN, PASSWORD, VIN, sample_frames
from securelog import (ALLOWED_IDS, LogError, allowed, derive_key, isotp_frames, isotp_messages,
                       open_log, read_candump, seal_log, wire_text)

KEY = derive_key(VIN, PASSWORD)


@pytest.fixture()
def blobs():
    return seal_log(KEY, VIN, sample_frames())


# ---- key ----

def test_key_is_256_bits_and_depends_on_vin_and_password():
    assert len(KEY) == 32
    assert derive_key(VIN, PASSWORD) == KEY
    assert derive_key(OTHER_VIN, PASSWORD) != KEY
    assert derive_key(VIN, "anotherpassword") != KEY


# ---- format v2: what must open ----

def test_round_trip_keeps_timestamps_ids_and_data(blobs):
    assert open_log(KEY, VIN, blobs) == sample_frames()


def test_header_plus_frames_plus_end(blobs):
    assert len(blobs) == len(sample_frames()) + 2


def test_empty_trip_still_opens():
    assert open_log(KEY, VIN, seal_log(KEY, VIN, [])) == []


def test_same_trip_encrypts_differently_each_time():
    assert seal_log(KEY, VIN, sample_frames()) != seal_log(KEY, VIN, sample_frames())


# ---- format v2: what must not open ----

def test_wrong_password_fails(blobs):
    with pytest.raises(LogError):
        open_log(derive_key(VIN, "wrongpassword1"), VIN, blobs)


def test_wrong_vin_fails_even_with_the_right_key(blobs):
    with pytest.raises(LogError):
        open_log(KEY, OTHER_VIN, blobs)


def test_flipped_byte_fails(blobs):
    blobs[3] = blobs[3][:-1] + bytes([blobs[3][-1] ^ 1])
    with pytest.raises(LogError):
        open_log(KEY, VIN, blobs)


@pytest.mark.parametrize("change", [
    lambda b: b[:3] + [b[2]] + b[3:],          # duplicated (replayed) message
    lambda b: b[:2] + [b[3], b[2]] + b[4:],    # two messages swapped
    lambda b: b[:2] + b[3:],                   # message deleted
    lambda b: b[:-1],                          # end message cut off (truncated)
    lambda b: b[:-2] + b[-1:],                 # last frame deleted, end kept
    lambda b: b[1:],                           # header missing
])
def test_replay_reorder_delete_truncate_all_fail(blobs, change):
    with pytest.raises(LogError):
        open_log(KEY, VIN, change(list(blobs)))


def test_message_spliced_from_another_trip_fails(blobs):
    other = seal_log(KEY, VIN, sample_frames())            # same VIN, same key, other session
    with pytest.raises(LogError):
        open_log(KEY, VIN, blobs[:2] + [other[2]] + blobs[3:])


def test_header_from_another_trip_fails(blobs):
    other = seal_log(KEY, VIN, sample_frames())
    with pytest.raises(LogError):
        open_log(KEY, VIN, [other[0]] + blobs[1:])


# ---- ISO-TP ----

@pytest.mark.parametrize("size", [1, 7, 8, 13, 100, 4095])
def test_isotp_round_trip(size):
    payload = bytes(range(256)) * 16
    text = wire_text([payload[:size]])
    assert list(isotp_messages(text)) == [payload[:size]]


def test_isotp_frames_are_8_bytes_with_flow_control():
    frames = isotp_frames(bytes(40))
    assert all(len(d) == 8 for _, d in frames)
    assert frames[1] == (0x708, bytes([0x30, 0, 0, 0, 0, 0, 0, 0]))


def test_isotp_rejects_oversize_payload():
    with pytest.raises(LogError):
        isotp_frames(bytes(4096))


@pytest.mark.parametrize("text", [
    "can1 700#1028",                              # frame shorter than 8 bytes
    "can1 123#0102030405060708",                  # unexpected CAN ID
    "can1 700#1010000000000000\ncan1 700#2200000000000000",   # consecutive frame out of order
    "can1 700#1010000000000000",                  # ends mid-message
    "not a frame at all",
    "can1 700#ZZ00000000000000",
])
def test_isotp_parser_rejects_malformed_logs(text):
    with pytest.raises(LogError):
        list(isotp_messages(text))


# ---- candump input and allowlist ----

def test_read_candump_parses_timestamp_extended_id_and_data():
    (frame,) = read_candump("(1604007042.461135) can1 18FEBF0B#80067D7D79777B79")
    assert frame == (1604007042.461135, 0x18FEBF0B, True, bytes.fromhex("80067D7D79777B79"))


@pytest.mark.parametrize("line", ["can1 123#ABC", "can1 123#00112233445566778899", "hello"])
def test_read_candump_rejects_bad_lines(line):
    with pytest.raises(LogError):
        list(read_candump(line))


def test_allowlist_keeps_named_signals_and_drops_request_pgn():
    assert all(allowed(i) for i in ALLOWED_IDS)
    assert not allowed(0x18EAFF31)        # J1939 Request (PGN EA00) from the sample log
    assert not allowed(0x7DF)             # OBD-II functional diagnostic request

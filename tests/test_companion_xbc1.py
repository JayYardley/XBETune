import hashlib
import hmac
import struct

import pytest

from xbetune import companion_xbc1 as W
from xbetune.overlay_companion import CompanionError

KEY = bytes(range(32))
SESSION = 0x1122334455667788
TITLE = 0x12345678
HEADER = struct.Struct("<4sHHIQIII")
SAMPLE = struct.Struct("<4s15I")


def telemetry(sequence=1, title=TITLE, uptime=100, total=16384,
              free=1000, minimum=900, kernel=5838):
    return SAMPLE.pack(b"XBT1", 0x00400001, sequence, title, 15, uptime,
                       total, free, minimum, 50, 20, 30, 0, 16667, kernel, 4096)


def independent_packet(sequence, sample, session=SESSION, dropped=0, key=KEY):
    body = HEADER.pack(b"XBC1", 1, 1, 96, session, sequence, dropped, 0) + sample
    return body + hmac.new(key, b"XBETune Companion XBC1 auth v1" + body, hashlib.sha256).digest()


def test_matches_independent_companion_c_wire_and_ack():
    record = telemetry()
    expected = independent_packet(1, record)
    assert W.seal_telemetry(KEY, SESSION, record) == expected
    assert W.open_packet(KEY, expected, session=SESSION, kind=1)[2].title_id == TITLE
    ack = HEADER.pack(b"XBC1", 1, 2, 32, SESSION, 1, 0, 0)
    assert W.seal_ack(KEY, SESSION, 1) == (
        ack + hmac.new(KEY, b"XBETune Companion XBC1 auth v1" + ack, hashlib.sha256).digest())
    assert W.open_packet(KEY, W.seal_ack(KEY, SESSION, 1), session=SESSION, kind=2) == (1, 0, None)


def test_authenticated_observation_never_attests_candidate_or_ftp():
    clock = [0.0]
    s = W.ObservationSession(KEY, SESSION, TITLE, clock=lambda: clock[0])
    assert s.snapshot()["state"] == "waiting"
    ack, snap = s.accept(independent_packet(1, telemetry()))
    assert len(ack) == 64 and snap["hmac_authenticated"] and snap["telemetry_fresh"]
    assert snap["reported_physical_bytes"] == 64 * 1024**2
    assert snap["current_free_bytes"] == 1000 * 4096
    for field in ("candidate_identity_verified", "guest_gameplay_verified",
                  "memory_reclamation_authorized", "native_720p_verified", "transfer_authorized"):
        assert snap[field] is False
    assert snap["encrypted"] is False
    assert "key" not in str(snap).lower()
    clock[0] = 5
    assert s.snapshot()["state"] == "stale"
    assert s.snapshot()["current_free_bytes"] is None
    with pytest.raises(CompanionError, match="no longer active"):
        s.accept(independent_packet(2, telemetry(sequence=2)))


def test_accepts_bounded_wrap_and_marks_missing_records_without_resetting_identity():
    s = W.ObservationSession(KEY, SESSION, TITLE)
    s.accept(independent_packet(0xFFFFFFFE, telemetry(sequence=0xFFFFFFFE,uptime=0xFFFFFFF0), dropped=2))
    _, report = s.accept(independent_packet(1, telemetry(sequence=1,uptime=10,free=950,minimum=850), dropped=3))
    assert report["samples"] == 2
    assert report["missing_records"] == 2
    assert report["producer_overwritten_records"] == 3
    assert report["current_free_bytes"] == 950 * 4096


@pytest.mark.parametrize("attack", [
    "wrong_mac", "wrong_key", "wrong_session", "length", "reserved",
    "wrong_magic", "wrong_kind", "wrong_header_length", "sequence_mismatch",
    "malformed_sample", "wrong_version",
])
def test_tampered_or_mismatched_packet_fails_closed(attack):
    raw = bytearray(independent_packet(1, telemetry()))
    key, session = KEY, SESSION
    if attack == "wrong_mac":
        raw[-1] ^= 1
    elif attack == "wrong_key":
        key = bytes([255]) * 32
    elif attack == "wrong_session":
        session ^= 1
    elif attack == "length":
        raw.pop()
    elif attack == "reserved":
        struct.pack_into("<I", raw, 28, 1)
    elif attack == "wrong_magic":
        raw[0] ^= 1
    elif attack == "wrong_kind":
        struct.pack_into("<H", raw, 6, 2)
    elif attack == "wrong_header_length":
        struct.pack_into("<I", raw, 8, 97)
    elif attack == "sequence_mismatch":
        struct.pack_into("<I", raw, 20, 2)
    elif attack == "malformed_sample":
        raw[32] ^= 1
    elif attack == "wrong_version":
        struct.pack_into("<H", raw, 4, 2)
    if attack not in ("wrong_mac", "wrong_key", "wrong_session", "length"):
        raw = bytearray(bytes(raw[:-32]) + hmac.new(
            KEY, W.AUTH_DOMAIN + bytes(raw[:-32]), hashlib.sha256).digest())
    with pytest.raises(CompanionError):
        W.open_packet(key, bytes(raw), session=session, kind=1)


@pytest.mark.parametrize("kwargs", [
    {"title": TITLE ^ 1},
    {"total": 32768},
    {"minimum": 950},
    {"kernel": 5713},
    {"uptime": 99},
])
def test_identity_or_runtime_regressions_fail_after_one_good_sample(kwargs):
    s = W.ObservationSession(KEY, SESSION, TITLE)
    s.accept(independent_packet(1, telemetry(uptime=100)))
    values = dict(sequence=2, uptime=101, minimum=850, free=950)
    values.update(kwargs)
    with pytest.raises(CompanionError):
        s.accept(independent_packet(2, telemetry(**values)))
    assert s.snapshot()["state"] == "failed"
    assert not s.snapshot()["hmac_authenticated"]


def test_replay_is_rejected_and_closes_authentication():
    s = W.ObservationSession(KEY, SESSION, TITLE)
    packet = independent_packet(1, telemetry())
    s.accept(packet)
    with pytest.raises(CompanionError, match="Duplicate"):
        s.accept(packet)
    assert s.snapshot()["state"] == "failed"


@pytest.mark.parametrize("bad", [bytes(32), bytes(31), b"", "1234", None])
def test_no_weak_or_implicit_secret(bad):
    with pytest.raises(CompanionError):
        W.ObservationSession(bad, SESSION, TITLE)


def test_wrong_wire_version_xbs1_is_not_companion_xbc1():
    sample = telemetry()
    old_header = struct.pack("<4sHHII", b"XBS1", 1, 3, len(sample), 1)
    old = old_header + sample + bytes(32)
    with pytest.raises(CompanionError):
        W.open_packet(KEY, old, session=SESSION, kind=1)

"""XBI1 prelude before XBC1: native-vector parity and fail-closed gating."""
import hashlib
import hmac
import struct

import pytest

from xbetune.companion_boot_identity import (
    DOMAIN, BODY, WIRE, BootClaim, EpochLedger, PreparedTarget,
    BoundTelemetrySession, path_digest, seal_claim, open_claim,
)
from xbetune.companion_xbc1 import seal_telemetry, open_packet
from xbetune.overlay_companion import CompanionError

KEY = bytes(range(1, 33))
OTHER = b"\x66" * 32
SESSION = 0x1122334455667788
TITLE = 0x4B550001
NONCE = bytes(range(0xA0, 0xB0))
XBE = hashlib.sha256(b"authored child data" * 40).hexdigest()
PATH = "Levels/Engine.XBE"
INI = "44" * 32
TELEMETRY = struct.Struct("<4s15I")


def frame(seq, title=TITLE):
    return TELEMETRY.pack(
        b"XBT1", 0x00400001, seq, title, 11,
        seq * 500 & 0xFFFFFFFF, 16384, 1000, 900,
        0, 0, 0, 0, 0, 5838, 0
    )


def claim(**kw):
    return seal_claim(
        kw.get("key", KEY), kw.get("session", SESSION),
        kw.get("title", TITLE), kw.get("epoch", 7),
        kw.get("nonce", NONCE), kw.get("xbe", XBE),
        kw.get("path", PATH), kw.get("ini", INI)
    )


def expected():
    return [PreparedTarget("levels/engine.xbe", TITLE, XBE, INI)]


def test_wire_matches_companion_native_fixed_c_fixture():
    assert BODY.size == 160 and WIRE == 192
    assert len(claim()) == 192
    data = claim()
    expected_body = struct.pack(
        "<4sHHIQII16s32s32s32sI16s",
        b"XBI1", 1, 1, 160, SESSION, TITLE, 7, NONCE,
        hashlib.sha256(b"authored child data" * 40).digest(),
        hashlib.sha256(b"levels/engine.xbe").digest(),
        bytes([0x44]) * 32, 1, bytes(16)
    )
    assert data[:160] == expected_body
    assert data[160:] == hmac.digest(KEY, DOMAIN + expected_body, "sha256")
    opened = open_claim(KEY, data, session=SESSION)
    assert opened == BootClaim(
        SESSION, TITLE, 7, NONCE, bytes.fromhex(XBE),
        path_digest("levels/engine.xbe"), bytes.fromhex(INI), True
    )
    assert path_digest("LEVELS\\ENGINE.XBE") == path_digest("levels/engine.xbe")


@pytest.mark.parametrize("wrong", [
    "levels//engine.xbe", "levels/../engine.xbe", "../engine.xbe",
    "D:\\engine.xbe", "/engine.xbe", "levels/foo?.xbe",
    "levels/engine.", "levels/engine.xbe/", "", "levels/\u00e9.xbe",
])
def test_reject_unsafe_path(wrong):
    with pytest.raises(CompanionError):
        path_digest(wrong)


def test_tamper_every_wire_byte_and_wrong_key_session():
    packet = claim()
    for i in range(len(packet)):
        bad = bytearray(packet)
        bad[i] ^= 1
        with pytest.raises(CompanionError):
            open_claim(KEY, bytes(bad), session=SESSION)
    for wrong in (b"", OTHER, bytes(32)):
        with pytest.raises(CompanionError):
            open_claim(wrong, packet, session=SESSION)
    with pytest.raises(CompanionError):
        open_claim(KEY, packet, session=SESSION + 1)
    for truncation in (0, 1, 31, 63, 127, 160, 191):
        with pytest.raises(CompanionError):
            open_claim(KEY, packet[:truncation], session=SESSION)


def test_recomputed_mac_with_unknown_fields_or_flag_is_still_refused():
    for index, value in ((144, 1), (140, 2), (4, 2), (6, 2),
                         (8, 20)):
        raw = bytearray(claim()[:160])
        raw[index] = value
        valid_mac = hmac.digest(KEY, DOMAIN + bytes(raw), "sha256")
        with pytest.raises(CompanionError):
            open_claim(KEY, bytes(raw) + valid_mac, session=SESSION)
    for begin, end in ((28, 44), (44, 76), (76, 108), (108, 140)):
        raw = bytearray(claim()[:160])
        raw[begin:end] = bytes(end - begin)
        signed = bytes(raw) + hmac.digest(KEY, DOMAIN + bytes(raw), "sha256")
        with pytest.raises(CompanionError):
            open_claim(KEY, signed, session=SESSION)


def test_missing_ini_is_canonical_zero_digest_not_claimed_loaded():
    pkt = seal_claim(KEY, SESSION, TITLE, 1, NONCE, XBE, "default.xbe")
    opened = open_claim(KEY, pkt, session=SESSION)
    assert not opened.ini_present and opened.ini_sha256 == bytes(32)
    ok = BoundTelemetrySession(KEY, SESSION, [
        PreparedTarget("default.xbe", TITLE, XBE, None, "unchanged")
    ])
    ack, snapshot = ok.accept_identity(pkt)
    assert len(ack) == 64
    assert not snapshot["ini_consumption_verified"]
    assert snapshot["member_role"] == "unchanged"


def test_identity_must_precede_telemetry_and_never_grants_patch_authority():
    observer = BoundTelemetrySession(KEY, SESSION, expected())
    packet = seal_telemetry(KEY, SESSION, frame(1))
    with pytest.raises(CompanionError, match="identity required"):
        observer.accept_telemetry(packet)
    assert observer.state == "failed"
    observer = BoundTelemetrySession(KEY, SESSION, expected())
    first_ack, before = observer.accept_identity(claim())
    assert len(first_ack) == 64
    assert open_packet(KEY, first_ack, session=SESSION, kind=2)[0] == 0
    assert before["identity_claim_matched_prepared_file"]
    assert not before["fresh_authenticated_telemetry"]
    ack, live = observer.accept_telemetry(packet)
    assert open_packet(KEY, ack, session=SESSION, kind=2)[0] == 1
    assert live["samples"] == 1 and live["fresh_authenticated_telemetry"]
    assert live["member_path"] == "levels/engine.xbe"
    assert not live["console_pairing_verified"]
    assert not live["loaded_executable_independently_verified"]
    assert not live["ini_consumption_verified"]
    assert not live["gameplay_verified"]
    assert not live["memory_optimisation_authorised"]
    assert not live["automatic_patch_authorised"]
    with pytest.raises(CompanionError):
        observer.accept_identity(claim())
    assert observer.state == "failed"


@pytest.mark.parametrize("change", [
    {"xbe": "aa"*32}, {"path": "demo/engine.xbe"},
    {"title": TITLE+1}, {"ini": "33"*32},
    {"ini": None}, {"epoch": 0}, {"nonce": bytes(16)},
])
def test_wrong_boot_identity_rejected_before_any_telemetry(change):
    if change.get("epoch") == 0 or change.get("nonce") == bytes(16):
        with pytest.raises(CompanionError):
            claim(**change)
        return
    pkt = claim(**change)
    observer = BoundTelemetrySession(KEY, SESSION, expected())
    with pytest.raises(CompanionError):
        observer.accept_identity(pkt)
    assert observer.state == "failed"
    assert not observer.snapshot()["identity_claim_matched_prepared_file"]


def test_reboot_cannot_continue_telemetry_under_old_title_session():
    ledger = EpochLedger()
    first = BoundTelemetrySession(KEY, SESSION, expected(), ledger=ledger)
    first.accept_identity(claim())
    first.accept_telemetry(seal_telemetry(KEY, SESSION, frame(4)))
    old_snapshot = first.snapshot()
    assert old_snapshot["samples"] == 1
    first.close("stale")
    assert not first.snapshot()["fresh_authenticated_telemetry"]
    second_key = b"\x99" * 32
    next_session = SESSION + 1
    next_nonce = bytes(range(0x70, 0x80))
    second = BoundTelemetrySession(second_key, next_session, [
        PreparedTarget("demo/default.xbe", TITLE, "aa"*32, None, "unchanged"),
        *expected()], ledger=ledger)
    pkt = seal_claim(second_key, next_session, TITLE, 1, next_nonce,
                     "aa"*32, "demo/default.xbe")
    _, claim_snapshot = second.accept_identity(pkt)
    assert claim_snapshot["member_path"] == "demo/default.xbe"
    assert claim_snapshot["samples"] == 0
    with pytest.raises(CompanionError):
        second.accept_telemetry(seal_telemetry(KEY, SESSION, frame(5)))
    assert second.state == "failed"
    replay = BoundTelemetrySession(second_key, next_session,
                                   [PreparedTarget("demo/default.xbe", TITLE, "aa"*32)], ledger=ledger)
    # The replay is refused even if the session key and HMAC are valid.
    with pytest.raises(CompanionError, match="Reused"):
        replay.accept_identity(pkt)
    assert replay.state == "failed"
    another_session = BoundTelemetrySession(b"\x77"*32, SESSION+2,
                                           expected(), ledger=ledger)
    with pytest.raises(CompanionError, match="Reused"):
        another_session.accept_identity(
            claim(key=b"\x77"*32, session=SESSION+2))
    assert another_session.state == "failed"


def test_reused_pairing_session_key_is_refused_even_with_new_session_id():
    ledger = EpochLedger()
    old = BoundTelemetrySession(KEY, SESSION, expected(), ledger=ledger)
    old.accept_identity(claim())
    newer = BoundTelemetrySession(KEY, SESSION+10, expected(), ledger=ledger)
    with pytest.raises(CompanionError, match="Reused"):
        newer.accept_identity(
            claim(session=SESSION+10, nonce=bytes(range(0x10, 0x20))))
    assert newer.state == "failed"


def test_duplicate_relative_path_and_failed_telemetry_never_succeed():
    with pytest.raises(CompanionError, match="Ambiguous"):
        BoundTelemetrySession(KEY, SESSION, [
            PreparedTarget("Levels/Engine.xbe", TITLE, XBE),
            PreparedTarget("levels\\ENGINE.xbe", TITLE, XBE),
        ])
    observer = BoundTelemetrySession(KEY, SESSION, expected())
    observer.accept_identity(claim())
    wrong_title = seal_telemetry(KEY, SESSION, frame(1, TITLE+3))
    with pytest.raises(CompanionError):
        observer.accept_telemetry(wrong_title)
    assert observer.state == "failed"
    assert not observer.snapshot()["fresh_authenticated_telemetry"]

"""Tests for bounded, unattributed research capture of the actual XBC1 stream."""
import copy
import json
import struct

import pytest

from xbetune.companion_xbc1 import ObservationSession, seal_telemetry
from xbetune import companion_xbc1_capture as C
from xbetune.overlay_companion import CompanionError

KEY = bytes(range(32))
SESSION_ID = 0x1122334455667788
TITLE = 0x12345678
RECORD = struct.Struct("<4s15I")


def sample(seq, uptime, free, minimum, frame_us=16667, title=TITLE):
    return RECORD.pack(b"XBT1", 0x00400001, seq, title, 15,
                       uptime, 16384, free, minimum,
                       40, 20, 18, 0, frame_us, 5838, 4096)


def get_report(receiver, seq, *, uptime, free, minimum, title=TITLE):
    packet = seal_telemetry(KEY, SESSION_ID,
                            sample(seq, uptime, free, minimum, title=title))
    _, result = receiver.accept(packet)
    return result


def test_true_xbc1_samples_stage_annotations_and_local_export_without_secrets(tmp_path):
    now = [20.0]
    receiver = ObservationSession(KEY, SESSION_ID, TITLE, clock=lambda: now[0])
    research = C.ResearchCapture(TITLE, clock=lambda: now[0])
    r1 = get_report(receiver, 1, uptime=100, free=1600, minimum=1500)
    assert research.observe(r1)
    now[0] += 0.4
    research.mark("menu")
    research.observe(get_report(receiver, 2, uptime=500, free=1400, minimum=1300))
    now[0] += 0.4
    research.mark("gameplay")
    research.observe(get_report(receiver, 3, uptime=900, free=1200, minimum=1100))
    document = research.finish("finished")
    assert document["end_state"] == "finished"
    assert len(document["rows"]) == 3
    assert [x["stage"] for x in document["rows"]] == ["other","menu","gameplay"]
    assert [x["segment"] for x in document["rows"]] == [0,1,2]
    assert all(document[name] is False for name in (
        "candidate_identity_verified", "configuration_consumption_verified",
        "gameplay_verified", "memory_improvement_verified",
        "frame_rate_improvement_verified", "automatic_patch_authorized"))
    summary = C.summarize(document)
    assert summary["samples"] == 3
    assert summary["baseline_comparison_approved"] is False
    assert summary["automatic_patch_authorized"] is False
    gameplay = next(x for x in summary["stages"] if x["stage"] == "gameplay")
    assert gameplay["lowest_observed_free_mib"] == round(1200*4096/1048576,2)
    assert gameplay["median_reported_fps"] == round(1000000/16667,2)
    assert gameplay["stage_confirmed_on_console"] is False
    path = tmp_path / "research.json"
    C.save_new(path, document)
    assert C.read(path) == document
    wire = path.read_text()
    for forbidden in (KEY.hex(), str(SESSION_ID), "192.168.", "remote_path",
                      "candidate_sha256", "mac", "auth_key", "session_id"):
        assert forbidden not in wire.lower()
    with pytest.raises(FileExistsError):
        C.save_new(path, document)
    with pytest.raises(CompanionError):
        research.observe(r1)


@pytest.mark.parametrize("bad", [
    {"schema": "xbetune-companion-session-v1"},
    {"candidate_identity_verified": True},
    {"automatic_patch_authorized": True},
    {"memory_improvement_verified": True},
    {"gameplay_verified": True},
    {"configuration_consumption_verified": True},
    {"encrypted": True},
])
def test_no_external_capture_can_claim_verified_game_or_optimisation(bad):
    research = C.ResearchCapture(TITLE)
    document = research.document()
    document.update(bad)
    with pytest.raises(CompanionError):
        C.validate(document)


def test_stale_duplicate_wrong_title_and_counter_regression_fail_closed():
    now = [0.0]
    receiver = ObservationSession(KEY, SESSION_ID, TITLE, clock=lambda: now[0])
    research = C.ResearchCapture(TITLE, clock=lambda: now[0])
    record = get_report(receiver, 1, uptime=10, free=1000, minimum=900)
    research.observe(record)
    with pytest.raises(CompanionError, match="regressed"):
        research.observe(record)
    stale = dict(record, telemetry_fresh=False)
    with pytest.raises(CompanionError):
        C.ResearchCapture(TITLE).observe(stale)
    wrong_title = dict(record, title_id=TITLE+1)
    with pytest.raises(CompanionError):
        C.ResearchCapture(TITLE).observe(wrong_title)
    wrong_claim = dict(record, candidate_identity_verified=True)
    with pytest.raises(CompanionError):
        C.ResearchCapture(TITLE).observe(wrong_claim)
    wrong_length = dict(record, current_free_bytes=100000000)
    with pytest.raises(CompanionError):
        C.ResearchCapture(TITLE).observe(wrong_length)


def test_import_refuses_duplicate_json_keys_and_unsafe_extra_data(tmp_path):
    path = tmp_path / "capture.json"
    doc = C.ResearchCapture(TITLE).document()
    doc["private_key"] = "nope"
    path.write_text(json.dumps(doc))
    with pytest.raises(CompanionError):
        C.read(path)
    good = C.ResearchCapture(TITLE).document()
    json_data = json.dumps(good)
    assert json_data.startswith('{"schema":')
    path.write_text(json_data.replace('{"schema":', '{"schema":"duplicate", "schema":', 1))
    with pytest.raises(CompanionError, match="Duplicate"):
        C.read(path)


def test_user_stage_notes_do_not_imply_guest_gameplay_or_baseline():
    captured = C.ResearchCapture(TITLE)
    captured.mark("fmv")
    report = captured.finish("disconnected")
    assert C.summarize(report)["stages"] == []
    assert report["stage_source"] == "manual_host_annotation"
    assert report["gameplay_verified"] is False
    assert C.summarize(report)["baseline_comparison_approved"] is False


def test_imported_title_declaration_is_not_cryptographic_identity():
    """An offline report may declare any valid title; only live HMAC binds it."""
    doc = C.ResearchCapture(TITLE).document()
    doc["title_id"] = TITLE + 1
    validated = C.validate(doc)
    assert validated["title_id"] == TITLE + 1
    assert validated["candidate_identity_verified"] is False
    assert validated["automatic_patch_authorized"] is False

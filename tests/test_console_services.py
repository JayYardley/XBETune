import copy

from xbetune.console_services import snapshot

DIGEST = "a" * 64
OLD = "b" * 64


def game():
    return {
        "phase": "test",
        "hardware": {"environment": "original_xbox"},
        "current": {"sha256": DIGEST, "directory": "attempt-one"},
    }


def test_no_session_never_claims_paired_or_live():
    a = snapshot(None)
    assert a["identity"] == "not_paired"
    assert a["live"] == "not_connected"
    assert a["transfer"] == "not_prepared"
    assert not a["active_xbe_identity_verified"]


def test_ftps_are_separate_from_live_and_manual_gameplay():
    session = game()
    session["current"]["deployment"] = {
        "patched_sha256": DIGEST, "files_verified": 2,
        "remote_path": r"F:\Games\Example",
        "verification_host": "192.168.137.42",
    }
    for fake in (
        {"companion_connected": True},
        {"companion_address": "192.168.137.42"},
        {"overlay_heartbeat": True},
        {"live_telemetry": {"authenticated": True}},
    ):
        variant = copy.deepcopy(session)
        variant.update(fake)
        state = snapshot(variant)
        assert state["transfer"] == "readback_recorded"
        assert state["live"] == "not_connected"
        assert state["identity"] == "not_paired"
        assert state["active_xbe_identity_verified"] is False
        assert state["ftp_proves_companion"] is False
        assert "not connected" in state["detail"]


def test_different_hash_or_unverified_receipt_does_not_claim_this_candidate_sent():
    session = game()
    session["current"]["deployment"] = {
        "patched_sha256": OLD, "files_verified": 2,
        "remote_path": r"F:\Games\Example",
    }
    assert snapshot(session)["transfer"] == "previous_or_different_test"
    session["current"]["deployment"]["patched_sha256"] = DIGEST
    session["current"]["deployment"]["files_verified"] = 0
    assert snapshot(session)["transfer"] == "ready_to_copy"
    session["current"]["deployment"]["files_verified"] = 2
    del session["current"]["deployment"]["remote_path"]
    assert snapshot(session)["transfer"] == "ready_to_copy"


def test_xemu_never_promotes_ftp_or_automatic_console_contact():
    session = game()
    session["hardware"]["environment"] = "xemu"
    session["current"]["deployment"] = {
        "patched_sha256": DIGEST, "files_verified": 2,
        "remote_path": r"F:\Games",
    }
    a = snapshot(session)
    assert a["transfer"] == "not_prepared"
    assert a["live"] == "not_connected"


def test_no_automatic_source_sharing_when_candidate_is_invalid():
    session = game()
    session["current"]["sha256"] = "a" * 63
    a = snapshot(session)
    assert a["candidate_xbe_sha256"] is None
    assert a["transfer"] == "ready_to_copy"



def test_local_multi_xbe_readback_is_a_hint_not_companion_or_ram_attestation():
    from xbetune.running_xbe import _observation, append_timeline
    s = game()
    s["current"]["key"] = "multi:" + DIGEST
    s["current"]["deployment"] = {
        "patched_sha256": DIGEST,
        "files_verified": 12,
        "remote_path": r"F:\Games\XBETune Library\test-abc",
    }
    append_timeline(s["current"], _observation(
        "running_unchanged_member_disk_match", "default.xbe",
        kind="unchanged"))
    snap = snapshot(s)
    assert snap["last_running_file_check"] == "running_unchanged_member_disk_match"
    assert "patched gameplay executable was not established" in snap["detail"]
    assert snap["identity"] == "not_paired"
    assert snap["live"] == "not_connected"
    assert snap["active_xbe_identity_verified"] is False
    assert snap["configuration_consumption_verified"] is False
    assert snap["running_xbe_in_memory_verified"] is False
    append_timeline(s["current"], _observation(
        "running_patched_member_disk_match", "levels/engine.xbe",
        kind="patched"))
    snap = snapshot(s)
    assert snap["last_running_file_check"] == "running_patched_member_disk_match"
    assert "not loaded code or gameplay" in snap["detail"]
    assert snap["gameplay_verified_by_companion"] is False
    assert snap["ftp_proves_companion"] is False


def test_injected_launch_check_fields_cannot_promote_connection():
    s = game()
    s["current"]["running_xbe_snapshots"] = [{
        "schema": "xbetune-running-xbe-observation-v1",
        "status": "not_an_actual_state",
        "member_path": "levels/engine.xbe",
        "active_xbe_identity_verified": True,
        "companion_session_verified": True,
    }]
    snap = snapshot(s)
    assert snap["last_running_file_check"] == "not_checked"
    assert snap["identity"] == "not_paired"
    assert not snap["active_xbe_identity_verified"]
    assert not snap["running_xbe_in_memory_verified"]

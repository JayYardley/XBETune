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

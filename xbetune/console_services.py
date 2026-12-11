"""Truthful one-console, two-service view for XBETune Suite.

FTP readback verifies transferred bytes at a selected endpoint; it is not
Companion pairing or runtime evidence. The advanced XBC1 research listener
must never automatically promote a session, XBE or prepared game to 'tested'.
This view is deliberately pure and cannot authorize a write or patch.
"""
from __future__ import annotations

import re

SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _sha(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def snapshot(session):
    """Conservative state for the default four-step workflow.

    A future paired-console controller must add verified cryptographic
    identity, source/candidate/INI readback and session lifetime independently.
    No legacy bool, IP, FTP receipt or XBC1 experiment currently proves that.
    """
    s = session if isinstance(session, dict) else {}
    hw = s.get("hardware")
    hw = hw if isinstance(hw, dict) else {}
    current = s.get("current")
    current = current if isinstance(current, dict) else {}
    receipt = current.get("deployment")
    receipt = receipt if isinstance(receipt, dict) else {}
    candidate = current.get("sha256")
    sent_hash = receipt.get("patched_sha256")
    transfer = "not_prepared"
    is_xbox = hw.get("environment") == "original_xbox"

    if is_xbox and current:
        transfer = "ready_to_copy"
        if _sha(candidate) and _sha(sent_hash) and sent_hash != candidate:
            transfer = "previous_or_different_test"
        elif (s.get("phase") == "test" and _sha(candidate)
              and sent_hash == candidate
              and type(receipt.get("files_verified")) is int
              and receipt["files_verified"] > 0
              and isinstance(receipt.get("remote_path"), str)
              and receipt["remote_path"].strip()):
            transfer = "readback_recorded"

    # Saved read-only observations describe the last *reported disk file*,
    # not live memory, connected Companion or a continuous launch trace.
    last = (current.get("running_xbe_snapshots") or [])
    last = last[-1] if isinstance(last, list) and last else {}
    last = last if isinstance(last, dict) else {}
    valid_statuses = (
        "running_patched_member_disk_match",
        "running_unchanged_member_disk_match",
        "unmapped_device_path", "different_path",
        "different_disk_bytes", "unavailable", "not_checked",
    )
    last_status = last.get("status") if (
        last.get("schema") == "xbetune-running-xbe-observation-v1"
        and last.get("status") in valid_statuses
        and isinstance(last.get("member_path"), (str, type(None)))
    ) else "not_checked"

    if transfer == "readback_recorded":
        detail = ("Xbox test files were transferred and read back. "
                  "That does not prove the game ran. "
                  "Automatic Companion live collection is not connected.")
    elif transfer == "previous_or_different_test":
        detail = ("The stored Xbox transfer is for a different test copy. "
                  "Transfer this candidate separately before playing. "
                  "Automatic Companion live collection is not connected.")
    elif transfer == "ready_to_copy":
        detail = ("The prepared Xbox files can be transferred independently. "
                  "Automatic Companion live collection is not connected. "
                  "Manual testing remains available.")
    else:
        detail = ("Manual Xbox and optional emulator testing remain available. "
                  "Automatic Companion pairing and live collection are not connected "
                  "to this workflow. FTP is a separate service.")

    if last_status == "running_patched_member_disk_match":
        detail += (" The last optional check matched the backing file of "
                   "a prepared patched XBE, not loaded code or gameplay.")
    elif last_status == "running_unchanged_member_disk_match":
        detail += (" The last optional check saw an unchanged XBE. "
                   "The patched gameplay executable was not established.")
    elif last_status in ("different_path", "different_disk_bytes",
                         "unmapped_device_path"):
        detail += (" The last optional running-XBE check did not establish "
                   "the intended prepared game copy.")

    return {
        "schema": "xbetune-console-services-v1",
        "identity": "not_paired",
        "live": "not_connected",
        "transfer": transfer,
        "last_running_file_check": last_status,
        "running_xbe_in_memory_verified": False,
        "candidate_xbe_sha256": candidate if _sha(candidate) else None,
        "active_xbe_identity_verified": False,
        "configuration_consumption_verified": False,
        "companion_session_verified": False,
        "gameplay_verified_by_companion": False,
        "ftp_proves_companion": False,
        "detail": detail,
    }

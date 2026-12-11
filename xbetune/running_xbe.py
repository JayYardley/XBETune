"""Read-only, point-in-time XBE identity for multi-executable Xbox games.

An Xbox debugger's reported launch path plus readback SHA-256 of that
*backing file* can identify a prepared sibling/nested XBE at this instant.
It cannot attest mapped RAM, title handoff history, loaded INI contents,
actual gameplay, Companion presence, or memory/HD performance. Every XBE
in a prepared bundle is considered separately; never assume default.xbe
continues to run after the next launch.

This optional path has no writes, FTP commands or network discovery.
Retail users without a debug-enabled monitor retain manual testing.
"""
from __future__ import annotations

import re
from pathlib import Path

from .xbdm_reader import Monitor, validated_console_path

SCHEMA = "xbetune-running-xbe-observation-v1"
MAX_MEMBERS = 128
MAX_XBE_BYTES = 32 * 1024 * 1024
STATES = (
    "not_checked", "unavailable", "different_path",
    "different_disk_bytes", "unmapped_device_path",
    "running_patched_member_disk_match", "running_unchanged_member_disk_match",
)
HASH = re.compile(r"[0-9a-f]{64}\Z")
DRIVE = re.compile(r"(?i)^[a-z]:\\")
DEVICE = re.compile(r"(?i)^\\Device\\(?:CdRom0|Harddisk0\\Partition[0-9]+)\\")


def _require(test, why):
    if not test:
        raise ValueError(why)


def _observation(status, member=None, *, kind=None):
    _require(status in STATES, "Unknown running XBE state")
    if status in ("running_patched_member_disk_match",
                  "running_unchanged_member_disk_match",
                  "different_disk_bytes"):
        member = _rel(member)
        _require(kind in ("patched", "unchanged"), "Invalid observed XBE role")
        if status == "running_patched_member_disk_match":
            _require(kind == "patched", "Mismatch between member role and result")
        if status == "running_unchanged_member_disk_match":
            _require(kind == "unchanged", "Mismatch between member role and result")
    else:
        _require(member is None and kind is None,
                 "Unmatched result cannot identify a member")
    return {
        "schema": SCHEMA,
        "status": status,
        "member_path": member,
        "member_kind": kind,
        # Full paths, IPs and raw executable bytes are never exposed.
        "backing_file_readback_match": status in (
            "running_patched_member_disk_match",
            "running_unchanged_member_disk_match"),
        "patched_member_observed": status == "running_patched_member_disk_match",
        "in_memory_executable_verified": False,
        "loaded_ini_verified": False,
        "companion_session_verified": False,
        "gameplay_or_performance_verified": False,
        "continuous_transition_trace": False,
    }


def _rel(value):
    _require(isinstance(value, str) and 1 <= len(value) <= 230,
             "Invalid bundle XBE pathname")
    name = value.replace("\\", "/")
    _require(not name.startswith("/") and ":" not in name
             and name.lower().endswith(".xbe"), "Invalid relative XBE pathname")
    parts = name.split("/")
    _require(all(p not in ("", ".", "..") for p in parts),
             "Unsafe bundle XBE pathname")
    _require(all(all(32 <= ord(c) < 127 and c not in '<>"|?*' for c in p)
                 and not p.endswith((" ", ".")) for p in parts),
             "Unsafe bundle XBE component")
    return "/".join(parts)


def targets(remote_root, members, prepared_root):
    """Produce a unique exact-path allowlist from a verified multi-XBE manifest.

    This is an identity table, not an executable-attachment plan or permission
    to launch/overwrite a game. For a separate complete-game FTP copy, the
    root is the exact isolated directory from the deployment receipt.
    """
    _require(isinstance(remote_root, str) and 3 <= len(remote_root) <= 240
             and isinstance(members, list) and 1 <= len(members) <= MAX_MEMBERS,
             "Missing or oversized verified multi-XBE scope")
    root = remote_root.rstrip("\\/")
    # The monitor can report a device alias, but the FTP receipt can only
    # establish a drive-letter path. Do not guess E:/F:/G: partition maps.
    _require(DRIVE.match(root) is not None, "Unknown deployment drive")
    root = validated_console_path(root + "\\default.xbe", ".xbe")[:-len("\\default.xbe")]
    prepared_root = Path(prepared_root)
    rows = {}
    for row in members:
        _require(isinstance(row, dict), "Invalid multi-XBE member")
        rel = _rel(row.get("path"))
        expected = row.get("patched_sha256")
        original = row.get("source_sha256")
        kind = row.get("status")
        _require(isinstance(expected, str) and HASH.fullmatch(expected)
                 and isinstance(original, str) and HASH.fullmatch(original)
                 and kind in ("patched", "unchanged")
                 and (kind != "unchanged" or expected == original),
                 "Invalid member digest or role")
        full = validated_console_path(root + "\\" + rel.replace("/", "\\"), ".xbe")
        key = full.casefold()
        _require(key not in rows, "Ambiguous case-insensitive XBE paths")
        # The verified local game tree never follows symlinks to prove a
        # member. Avoid silently reading files outside the staging root.
        p = prepared_root.joinpath(*rel.split("/"))
        # Refuse a linked parent directory too, not just a linked leaf.
        resolved_root = prepared_root.resolve()
        _require(not prepared_root.is_symlink()
                 and not p.is_symlink()
                 and p.resolve().is_relative_to(resolved_root)
                 and not any(parent.is_symlink() for parent in p.parents
                             if parent != prepared_root)
                 and p.is_file(), "Prepared XBE member unavailable")
        size = p.stat().st_size
        _require(size > 0, "Invalid prepared XBE size")
        rows[key] = {
            "relative": rel, "kind": kind,
            "expected_sha256": expected, "prepared": p, "size": size,
        }
    return rows


def inspect(folder, session, host, *, progress=lambda _: None,
            stopped=lambda: False, monitor_factory=Monitor):
    """Identify exactly one currently reported multi-XBE backing file.

    Only the optional explicitly configured debug monitor is consulted.
    The current manifest and readback receipt must match before contact.
    A device alias or changed title returns unverified, never a guessed
    result for another XBE with the same basename.
    """
    from . import auto_pipeline as A
    s = session if isinstance(session, dict) else {}
    c = s.get("current") or {}
    d = c.get("deployment") or {}
    hw = s.get("hardware") or {}
    if (s.get("phase") != "test" or not str(c.get("key", "")).startswith("multi:")
        or hw.get("environment") != "original_xbox"
        or hw.get("bios") != "Cerbios debug"
        or d.get("patched_sha256") != c.get("sha256")
        or not (d.get("deployment_kind") == "multi_complete"
                or d.get("replacement") is True)
        or type(d.get("files_verified")) is not int
        or d["files_verified"] <= 0
        or not d.get("remote_path") or stopped()):
        return _observation("not_checked")
    try:
        out, manifest = A.current_manifest(folder, s)
        scope = targets(d["remote_path"], manifest["members"], out.parent)
        if stopped():
            return _observation("not_checked")
        progress("Reading the currently reported executable (optional, read-only)…")
        with monitor_factory(host, timeout=2) as monitor:
            running = validated_console_path(monitor.running_image(), ".xbe")
            key = running.casefold()
            if DEVICE.match(running):
                # Even identical suffixes do not establish an E/F/G mapping.
                return _observation("unmapped_device_path")
            item = scope.get(key)
            if item is None:
                return _observation("different_path")
            if stopped() or item["size"] > MAX_XBE_BYTES:
                return _observation("unavailable")
            # A file may be replaced between manifest validation and this
            # read; check the original bytes again, before and after network.
            if A.digest(item["prepared"]) != item["expected_sha256"]:
                return _observation("unavailable")
            progress("Comparing bounded running-XBE backing-file bytes…")
            digest = monitor.hash_running_xbe(
                running, item["size"], stopped=stopped)
            if stopped() or monitor.running_image().casefold() != key:
                return _observation("unavailable")
            if A.digest(item["prepared"]) != item["expected_sha256"]:
                return _observation("unavailable")
            if digest != item["expected_sha256"]:
                return _observation("different_disk_bytes", item["relative"],
                                    kind=item["kind"])
            state = ("running_patched_member_disk_match" if
                     item["kind"] == "patched" else
                     "running_unchanged_member_disk_match")
            return _observation(state, item["relative"], kind=item["kind"])
    except (OSError, ValueError, KeyError, TypeError, TimeoutError):
        # No failure of this optional proof should block manual reporting.
        return _observation("unavailable")


def describe(observation):
    """A user-facing explanation that does not invent runtime attestation."""
    o = observation if isinstance(observation, dict) else {}
    state = o.get("status", "unavailable")
    member = o.get("member_path") or "this game"
    messages = {
        "not_checked": ("Running XBE not checked. Copying files and launching "
                        "the game are separate from live identity verification."),
        "unavailable": ("The optional running-XBE readback could not be "
                        "completed. Continue manual testing; no result was assumed."),
        "different_path": ("The console reports an executable outside this "
                           "prepared game's verified XBE list. This test copy "
                           "has not been identified as running."),
        "different_disk_bytes": (member + " is reported as running, but its "
                                 "backing file does not match the prepared bytes."),
        "unmapped_device_path": ("The console reported a device path that "
                                 "cannot be matched to the FTP drive with "
                                 "independent evidence. No executable match claimed."),
        "running_unchanged_member_disk_match": (
            member + " is an unchanged XBE in this game. Its backing file "
            "matches; that does NOT show the patched gameplay XBE ran. "
            "Continue through the game's launcher and check again if possible."),
        "running_patched_member_disk_match": (
            member + " is a patched test XBE and its reported backing file "
            "matches. Loaded code in RAM, INI use, gameplay and Companion "
            "telemetry remain unverified."),
    }
    return messages.get(state, messages["unavailable"])


def append_timeline(current, observed, *, max_entries=32):
    """Bounded local snapshots, NOT continuous tracing between observations."""
    _require(isinstance(current, dict) and isinstance(observed, dict)
             and observed.get("schema") == SCHEMA
             and observed.get("status") in STATES,
             "Invalid local XBE observation")
    _require(observed == _observation(observed["status"],
        observed.get("member_path"), kind=observed.get("member_kind")),
        "Untrusted XBE observation fields")
    rows = current.get("running_xbe_snapshots", [])
    _require(isinstance(rows, list) and len(rows) <= max_entries,
             "Invalid running-XBE history")
    previous = rows[-1] if rows else None
    row = {
        **observed,
        "changed_since_previous_check": bool(previous and
            (previous.get("status"), previous.get("member_path")) !=
            (observed["status"], observed["member_path"])),
    }
    current["running_xbe_snapshots"] = (rows + [row])[-max_entries:]
    return row



def preserved_history(current):
    """Sanitize saved snapshots before a completed multi-game report.

    This is intentionally *not* a continuously authenticated executable
    history. Only records matching the pure nonauthorising shape survive.
    Missing, tampered or unbounded notes are discarded rather than making
    normal gameplay reporting depend on an optional debug monitor.
    """
    rows = current.get("running_xbe_snapshots") if isinstance(current, dict) else None
    if not isinstance(rows, list):
        return []
    kept = {}
    for row in rows[-32:]:
        if not isinstance(row, dict):
            continue
        try:
            canonical = _observation(
                row.get("status"), row.get("member_path"),
                kind=row.get("member_kind"))
            if any(row.get(k) != v for k, v in canonical.items()):
                continue
            append_timeline(kept, canonical)
        except (TypeError, ValueError, KeyError):
            continue
    return kept.get("running_xbe_snapshots", [])

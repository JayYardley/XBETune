"""Bounded PC-side capture of actual authenticated Companion XBC1 telemetry.

Unlike the older proposed XBS1 capture protocol, XBC1 has no challenge
exchange or candidate/INI digest. An authenticated XBC1 HMAC proves only
possession of an already-provisioned session key. These local research records
MUST NOT be consumed as candidate runtime evidence or trigger modifications.
Host-selected stages are labels, not verified guest game stages.
"""
from __future__ import annotations

import json
import math
import statistics
import time
import uuid
from pathlib import Path

from .companion_capture import STAGES
from .overlay_companion import CompanionError

SCHEMA = "xbetune-xbc1-research-capture-v1"
MAX_ROWS = 4096
MAX_SPAN_MS = 60 * 60 * 1000
MAX_EXPORT_BYTES = 2 * 1024 * 1024
END_STATES = ("incomplete", "finished", "stale", "failed", "disconnected",
              "capacity", "cancelled")
REPORT_KEYS = frozenset({
    "schema", "state", "hmac_authenticated", "encrypted", "telemetry_fresh",
    "title_id", "samples", "missing_records", "producer_overwritten_records",
    "reported_kernel_build", "reported_physical_bytes", "current_free_bytes",
    "current_frame_us", "candidate_identity_verified",
    "guest_gameplay_verified", "memory_reclamation_authorized",
    "native_720p_verified", "transfer_authorized",
})
ROW_KEYS = frozenset({
    "elapsed_ms", "stage", "segment", "sample", "missing",
    "producer_overwritten_records", "physical_bytes", "free_bytes", "frame_us",
    "kernel_build",
})


def _require(condition, message):
    if not condition:
        raise CompanionError(message)


def _uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def _optional(value, maximum):
    return value is None or _uint(value, maximum)


def _check_report(report, expected_title):
    _require(isinstance(report, dict) and set(report) == REPORT_KEYS
             and report["schema"] == "xbetune-companion-xbc1-research-v1"
             and report["state"] == "authenticated"
             and report["hmac_authenticated"] is True
             and report["telemetry_fresh"] is True
             and report["encrypted"] is False
             and all(report[name] is False for name in (
                 "candidate_identity_verified", "guest_gameplay_verified",
                 "memory_reclamation_authorized", "native_720p_verified",
                 "transfer_authorized"))
             and report["title_id"] == expected_title,
             "Research capture requires live, exact-title XBC1 observations")
    _require(_uint(report["samples"], MAX_ROWS) and report["samples"] > 0
             and _uint(report["missing_records"], 0xFFFFFFFFFFFFFFFF)
             and _uint(report["producer_overwritten_records"], 0xFFFFFFFF),
             "Invalid live telemetry counters")
    _require(_optional(report["reported_kernel_build"], 0xFFFFFFFF)
             and _optional(report["current_frame_us"], 0xFFFFFFFF)
             and _optional(report["reported_physical_bytes"], 0xFFFFFFFF * 4096)
             and _optional(report["current_free_bytes"], 0xFFFFFFFF * 4096),
             "Invalid live telemetry metrics")
    total, free = report["reported_physical_bytes"], report["current_free_bytes"]
    _require(total is None or total > 0 and total % 4096 == 0, "Invalid reported physical RAM")
    _require(free is None or total is not None and free <= total
             and free % 4096 == 0, "Free memory exceeds reported total")
    return report


class ResearchCapture:
    """Single-owner volatile XBC1 timeline; deliberately no executable binding."""

    def __init__(self, title_id, *, clock=time.monotonic):
        _require(_uint(title_id, 0xFFFFFFFF), "Expected a 32-bit title ID")
        self.title_id = title_id
        self.clock = clock
        self.started = clock()
        _require(math.isfinite(self.started), "Invalid monotonic clock")
        self.run_id = uuid.uuid4().hex
        self.rows = []
        self.stage = "other"
        self.segment = 0
        self._end_state = None
        self._total = None
        self._kernel = None

    def mark(self, stage):
        _require(self._end_state is None and stage in STAGES,
                 "Research capture ended or stage is unknown")
        if stage != self.stage:
            _require(self.segment < MAX_ROWS, "Too many host stage markers")
            self.segment += 1
            self.stage = stage
        return self.stage

    def observe(self, report):
        _require(self._end_state is None, "Research capture is closed")
        r = _check_report(report, self.title_id)
        elapsed = (self.clock() - self.started) * 1000
        _require(math.isfinite(elapsed) and elapsed >= 0,
                 "Research capture clock regressed")
        if len(self.rows) >= MAX_ROWS or elapsed > MAX_SPAN_MS:
            self._end_state = "capacity"
            return False
        if self.rows:
            prior = self.rows[-1]
            _require(r["samples"] > prior["sample"]
                     and r["missing_records"] >= prior["missing"]
                     and elapsed >= prior["elapsed_ms"],
                     "Research capture counters regressed or replayed")
        if self._total is not None and r["reported_physical_bytes"] != self._total:
            raise CompanionError("Research capture hardware changed")
        if self._kernel is not None and r["reported_kernel_build"] != self._kernel:
            raise CompanionError("Research capture kernel changed")
        if r["reported_physical_bytes"] is not None:
            self._total = r["reported_physical_bytes"]
        if r["reported_kernel_build"] is not None:
            self._kernel = r["reported_kernel_build"]
        self.rows.append({
            "elapsed_ms": int(elapsed),
            "stage": self.stage,
            "segment": self.segment,
            "sample": r["samples"],
            "missing": r["missing_records"],
            "producer_overwritten_records": r["producer_overwritten_records"],
            "physical_bytes": r["reported_physical_bytes"],
            "free_bytes": r["current_free_bytes"],
            "frame_us": r["current_frame_us"],
            "kernel_build": r["reported_kernel_build"],
        })
        return True

    def finish(self, reason="incomplete"):
        _require(reason in END_STATES, "Invalid research completion state")
        if self._end_state is None:
            self._end_state = reason
        return self.document()

    def document(self):
        """No network path, IP, secret, challenge, MAC or candidate XBE digest."""
        data = {
            "schema": SCHEMA, "run_id": self.run_id,
            "title_id": self.title_id,
            "end_state": self._end_state or "incomplete",
            "stage_source": "manual_host_annotation",
            "telemetry_source": "authenticated_xbc1_session_observed_by_host",
            "candidate_identity_verified": False,
            "configuration_consumption_verified": False,
            "gameplay_verified": False,
            "memory_improvement_verified": False,
            "frame_rate_improvement_verified": False,
            "automatic_patch_authorized": False,
            "rows": [dict(row) for row in self.rows],
        }
        return validate(data)


def validate(document):
    _require(isinstance(document, dict) and set(document) == {
        "schema", "run_id", "title_id", "end_state", "stage_source",
        "telemetry_source", "candidate_identity_verified",
        "configuration_consumption_verified", "gameplay_verified",
        "memory_improvement_verified", "frame_rate_improvement_verified",
        "automatic_patch_authorized", "rows",
    } and document["schema"] == SCHEMA
             and document["stage_source"] == "manual_host_annotation"
             and document["telemetry_source"] ==
             "authenticated_xbc1_session_observed_by_host"
             and all(document[key] is False for key in (
                 "candidate_identity_verified", "configuration_consumption_verified",
                 "gameplay_verified", "memory_improvement_verified",
                 "frame_rate_improvement_verified", "automatic_patch_authorized")),
             "Untrusted or privileged XBC1 capture document")
    _require(isinstance(document["run_id"], str)
             and len(document["run_id"]) == 32
             and all(c in "0123456789abcdef" for c in document["run_id"])
             and _uint(document["title_id"], 0xFFFFFFFF)
             and document["end_state"] in END_STATES,
             "Invalid research run identity")
    rows = document["rows"]
    _require(isinstance(rows, list) and len(rows) <= MAX_ROWS, "Research rows exceed limit")
    previous = None
    for value in rows:
        _require(isinstance(value, dict) and set(value) == ROW_KEYS
                 and _uint(value["elapsed_ms"], MAX_SPAN_MS)
                 and value["stage"] in STAGES
                 and _uint(value["segment"], MAX_ROWS)
                 and _uint(value["sample"], MAX_ROWS)
                 and value["sample"] > 0
                 and _uint(value["missing"], 0xFFFFFFFFFFFFFFFF)
                 and _uint(value["producer_overwritten_records"], 0xFFFFFFFF)
                 and _optional(value["physical_bytes"], 0xFFFFFFFF * 4096)
                 and _optional(value["free_bytes"], 0xFFFFFFFF * 4096)
                 and _optional(value["frame_us"], 0xFFFFFFFF)
                 and _optional(value["kernel_build"], 0xFFFFFFFF),
                 "Invalid research row fields")
        total, free = value["physical_bytes"], value["free_bytes"]
        _require(total is None or total > 0 and total % 4096 == 0,
                 "Invalid reported physical memory")
        _require(free is None or total is not None and free <= total
                 and free % 4096 == 0, "Invalid reported free memory")
        if previous:
            _require(value["elapsed_ms"] >= previous["elapsed_ms"]
                     and value["sample"] > previous["sample"]
                     and value["missing"] >= previous["missing"]
                     and value["segment"] >= previous["segment"]
                     and (value["segment"] != previous["segment"] or
                          value["stage"] == previous["stage"]),
                     "Research timeline regressed")
            for name in ("physical_bytes", "kernel_build"):
                old = previous[name]
                _require(old is None or old == value[name],
                         "Reported hardware changed during research")
        previous = value
    return {**{key: document[key] for key in document if key != "rows"},
            "rows": [dict(row) for row in rows]}


def summarize(document):
    cap = validate(document)
    observations = []
    for stage in STAGES:
        selected = [row for row in cap["rows"] if row["stage"] == stage]
        if not selected:
            continue
        free = [row["free_bytes"] for row in selected
                if row["free_bytes"] is not None]
        frame = [row["frame_us"] for row in selected
                 if row["frame_us"] is not None and 0 < row["frame_us"] < 1_000_000]
        observations.append({
            "stage": stage, "samples": len(selected),
            "lowest_observed_free_mib": (round(min(free) / 1048576, 2)
                                         if free else None),
            "median_reported_fps": (round(1_000_000 / statistics.median(frame), 2)
                                    if frame else None),
            "stage_confirmed_on_console": False,
        })
    return {
        "schema": "xbetune-xbc1-unattributed-summary-v1",
        "samples": len(cap["rows"]), "stages": observations,
        "missing_records": cap["rows"][-1]["missing"] if cap["rows"] else 0,
        "end_state": cap["end_state"],
        "candidate_identity_verified": False,
        "baseline_comparison_approved": False,
        "automatic_patch_authorized": False,
        "notice": ("Unattributed Companion observations, with manual host stage "
                   "labels only; neither running XBE nor INI has been attested."),
    }


def save_new(path, document):
    """Explicit local research export only; never overwrite or stage a patch."""
    data = json.dumps(validate(document), sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")
    _require(len(data) <= MAX_EXPORT_BYTES, "Research capture export exceeds limit")
    with Path(path).open("xb") as file:
        file.write(data)
    return len(data)


def read(path):
    with Path(path).open("rb") as file:
        raw = file.read(MAX_EXPORT_BYTES + 1)
    _require(len(raw) <= MAX_EXPORT_BYTES, "Research capture file exceeds limit")
    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result, "Duplicate research JSON key")
            result[key] = value
        return result
    try:
        decoded = json.loads(raw, object_pairs_hook=no_duplicates)
    except CompanionError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CompanionError("Invalid research capture JSON") from exc
    return validate(decoded)

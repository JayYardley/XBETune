"""Bounded, local observation timeline and like-for-like research comparison.

Host stage labels and declared scope are not runtime attestations. Export
contains no session challenge, MAC, key, network address or executable bytes.
Imported documents are untrusted; metrics are recomputed from allowlisted
rows. No result of this module can authorize a patch.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import statistics
import time
import uuid

from .companion_session import Session
from .overlay_companion import CompanionError

SCHEMA = "xbetune-companion-capture-v1"
STAGES = ("startup", "menu", "loading", "gameplay", "fmv",
          "heavy_effects", "pause", "mission_end", "other")
MAX_ROWS = 16384
MAX_BYTES = 8 * 1024 * 1024
MAX_MS = 24 * 3600 * 1000
MAX_U32 = 0xffffffff
MAX_PAGE_BYTES = MAX_U32 * 4096
SCOPE_FIELDS = ("title_id", "source_sha256", "candidate_sha256", "ini_sha256",
                "environment", "ram_mb", "cpu_mhz", "scenario", "instrumentation",
                "variant")
ROW_FIELDS = ("elapsed_ms", "stage", "segment", "sample", "missing",
              "physical_bytes", "free_bytes", "minimum_free_bytes",
              "frame_us", "kernel_build")
END_STATES = ("finished", "disconnected", "failed", "stale", "capacity", "incomplete")
MIN_SAMPLES = 10
MIN_SPAN_MS = 5000
MAX_GAP_MS = 2500


def require(condition, message):
    if not condition:
        raise CompanionError(message)


def uint(value, maximum=MAX_U32):
    return type(value) is int and 0 <= value <= maximum


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def tag(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value) is not None


def scope(value):
    require(isinstance(value, dict) and set(value) == set(SCOPE_FIELDS),
            "Capture scope fields differ")
    require(uint(value["title_id"]), "Invalid title ID")
    require(all(digest(value[k]) for k in ("source_sha256", "candidate_sha256", "ini_sha256")),
            "Invalid scope digest")
    require(value["environment"] in ("original_xbox", "xemu", "synthetic"),
            "Unsupported environment")
    require(type(value["ram_mb"]) is int and value["ram_mb"] in (64, 128),
            "Invalid declared RAM")
    require(uint(value["cpu_mhz"], 3000) and value["cpu_mhz"] >= 100,
            "Invalid declared CPU clock")
    require(all(tag(value[k]) for k in ("scenario", "instrumentation", "variant")),
            "Use short local scope labels without paths")
    return {k: value[k] for k in SCOPE_FIELDS}


def _page(value):
    return value is None or (uint(value, MAX_PAGE_BYTES) and value % 4096 == 0)


def _row(value):
    require(isinstance(value, dict) and set(value) == set(ROW_FIELDS),
            "Invalid capture row")
    r = {k: value[k] for k in ROW_FIELDS}
    require(uint(r["elapsed_ms"], MAX_MS) and r["stage"] in STAGES
            and uint(r["segment"], MAX_ROWS) and uint(r["sample"], MAX_ROWS)
            and r["sample"] > 0 and uint(r["missing"], MAX_ROWS * MAX_U32),
            "Invalid capture row counters")
    require(all(_page(r[k]) for k in ("physical_bytes", "free_bytes", "minimum_free_bytes")),
            "Invalid page units")
    total, free, minimum = (r[k] for k in ("physical_bytes", "free_bytes", "minimum_free_bytes"))
    require(total is None or total > 0, "Invalid physical total")
    require(minimum is None or total is not None and minimum <= total, "Invalid free minimum")
    require(free is None or total is not None and minimum is not None and minimum <= free <= total,
            "Invalid available pages")
    for k in ("frame_us", "kernel_build"):
        require(r[k] is None or uint(r[k]) and r[k] > 0, "Invalid optional metric")
    return r


def validate(document):
    require(isinstance(document, dict) and set(document) ==
            {"schema", "run_id", "scope", "end_state", "rows"}
            and document["schema"] == SCHEMA, "Unsupported capture document")
    require(isinstance(document["run_id"], str) and
            re.fullmatch(r"[0-9a-f]{32}", document["run_id"]) is not None,
            "Invalid run identifier")
    sc = scope(document["scope"])
    require(document["end_state"] in END_STATES, "Invalid capture end state")
    rows = document["rows"]
    require(isinstance(rows, list) and len(rows) <= MAX_ROWS, "Capture exceeds row limit")
    out = []
    total = kernel = minimum = None
    for value in rows:
        r = _row(value)
        if out:
            p = out[-1]
            require(r["elapsed_ms"] >= p["elapsed_ms"] and
                    r["sample"] > p["sample"] and r["missing"] >= p["missing"] and
                    r["segment"] >= p["segment"], "Capture counters regressed")
            require(r["segment"] != p["segment"] or r["stage"] == p["stage"],
                    "Stage changed without a segment")
        for key, previous in (("physical_bytes", total), ("kernel_build", kernel)):
            require(previous is None or r[key] == previous,
                    "Reported hardware changed or disappeared")
        if minimum is not None:
            require(r["minimum_free_bytes"] is not None and r["minimum_free_bytes"] <= minimum,
                    "Minimum-free counter regressed or disappeared")
        total, kernel, minimum = (r["physical_bytes"], r["kernel_build"], r["minimum_free_bytes"])
        out.append(r)
    return {"schema": SCHEMA, "run_id": document["run_id"], "scope": sc,
            "end_state": document["end_state"], "rows": out}


class Recorder:
    """Single owner; call observe after each accepted transport frame.

    Heartbeats do not add rows. Skipped host observations remain visible in
    sample-number gaps. Stage annotations never claim game-side detection.
    """
    def __init__(self, session, declared_scope, *, clock=time.monotonic):
        self.scope = scope(declared_scope)
        require(isinstance(session, Session), "Expected companion session")
        require(session.expected.title_id == self.scope["title_id"] and
                session.expected.candidate_sha256 == self.scope["candidate_sha256"],
                "Capture scope does not match expected session")
        require(session.samples == 0 and session.state in ("awaiting_hello", "connected"),
                "Start recording before the first sample")
        self.session = session
        self.clock = clock
        self.started = clock()
        self.stage = "startup"
        self.segment = 0
        self.rows = []
        self.run_id = uuid.uuid4().hex
        self.end_state = None

    def mark(self, stage):
        require(self.end_state is None and stage in STAGES, "Invalid stage or ended capture")
        require(self.segment < MAX_ROWS, "Stage limit reached")
        require(self.session.samples == (self.rows[-1]["sample"] if self.rows else 0),
                "Observe pending samples before changing stage")
        self.segment += 1
        self.stage = stage

    def observe(self):
        require(self.end_state is None, "Capture ended")
        s = self.session.snapshot()
        if s["state"] not in ("awaiting_hello", "connected"):
            self.finish(s["state"] if s["state"] in ("failed", "stale") else "disconnected")
            return False
        if not s["telemetry_fresh"] or not s["samples"]:
            return False
        if self.rows and s["samples"] == self.rows[-1]["sample"]:
            return False
        elapsed = (self.clock() - self.started) * 1000
        if len(self.rows) >= MAX_ROWS or s["samples"] > MAX_ROWS or elapsed > MAX_MS:
            self.finish("capacity")
            return False
        require(math.isfinite(elapsed) and elapsed >= 0, "Invalid host clock")
        r = _row({"elapsed_ms": int(elapsed), "stage": self.stage, "segment": self.segment,
                  "sample": s["samples"], "missing": s["missing_samples"],
                  "physical_bytes": s["reported_physical_bytes"],
                  "free_bytes": s["current_free_bytes"],
                  "minimum_free_bytes": s["minimum_reported_free_bytes"],
                  "frame_us": s["current_frame_us"], "kernel_build": s["reported_kernel_build"]})
        require(not self.rows or r["elapsed_ms"] >= self.rows[-1]["elapsed_ms"],
                "Host clock regressed")
        self.rows.append(r)
        return True

    def finish(self, reason="finished"):
        require(reason in END_STATES, "Invalid capture end reason")
        if self.end_state is None:
            state = self.session.snapshot()["state"]
            if state in ("failed", "stale"):
                reason = state
            elif state == "closed" and reason == "finished":
                reason = "disconnected"
            if reason == "finished" and (not self.rows or
                    self.rows[-1]["sample"] != self.session.samples or
                    self.rows[-1]["segment"] != self.segment):
                reason = "incomplete"
            self.end_state = reason
        return validate({"schema": SCHEMA, "run_id": self.run_id, "scope": self.scope,
                         "end_state": self.end_state, "rows": self.rows})


def load(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "Capture exceeds file limit")
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, "Duplicate JSON key")
            result[k] = v
        return result
    try:
        return validate(json.loads(raw, object_pairs_hook=pairs))
    except CompanionError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CompanionError("Malformed capture JSON") from exc


def save(path, document):
    data = json.dumps(validate(document), separators=(",", ":"), allow_nan=False).encode()
    require(len(data) <= MAX_BYTES, "Capture exceeds file limit")
    with Path(path).open("xb") as f:
        f.write(data)


def _stats(values):
    if not values:
        return None
    a = sorted(values)
    return {"count": len(a), "min": a[0], "median": statistics.median(a),
            "p95": a[math.ceil(.95 * len(a)) - 1], "max": a[-1]}


def _segments(doc):
    result = []
    for r in doc["rows"]:
        if not result or result[-1][0]["segment"] != r["segment"]:
            result.append([])
        result[-1].append(r)
    return result


def summarize(document):
    doc = validate(document)
    result = []
    prior = None
    for rows in _segments(doc):
        first, last = rows[0], rows[-1]
        # Count boundary loss against the new segment as well: conservative.
        start_sample = prior["sample"] if prior else 0
        start_missing = prior["missing"] if prior else 0
        host_loss = last["sample"] - start_sample - len(rows)
        guest_loss = last["missing"] - start_missing
        gap = max([b["elapsed_ms"] - a["elapsed_ms"] for a,b in zip(rows, rows[1:])] or [0])
        duration = last["elapsed_ms"] - first["elapsed_ms"]
        mem = _stats([r["free_bytes"] for r in rows if r["free_bytes"] is not None])
        frames = _stats([r["frame_us"] for r in rows if r["frame_us"] is not None])
        coverage = (len(rows) >= MIN_SAMPLES and duration >= MIN_SPAN_MS
                    and not host_loss and not guest_loss and gap <= MAX_GAP_MS
                    and doc["end_state"] == "finished")
        result.append({"stage": first["stage"], "segment": first["segment"],
            "samples": len(rows), "span_ms": duration, "max_host_gap_ms": gap,
            "host_sample_loss": host_loss, "producer_sample_loss": guest_loss,
            "free_bytes": mem, "sampled_frame_us": frames,
            "memory_coverage": bool(coverage and mem and mem["count"] == len(rows)),
            "frame_coverage": bool(coverage and frames and frames["count"] == len(rows))})
        prior = last
    return {"schema": "xbetune-companion-research-summary-v1", "run_id": doc["run_id"],
            "scope": doc["scope"], "end_state": doc["end_state"],
            "segments": result, "fmv_transitions": _fmv_transitions(result),
            "candidate_identity_verified": False, "patch_qualification_authorized": False}


def _fmv_transitions(segments):
    """Research lead: adjacent annotated gameplay / FMV / gameplay windows.

    Medians reduce dependence on isolated samples; minima are phase-local.
    No causal attribution, allocator identity, or guaranteed reclaimable bytes.
    """
    result = []
    for before, movie, after in zip(segments, segments[1:], segments[2:]):
        if (before["stage"], movie["stage"], after["stage"]) != ("gameplay", "fmv", "gameplay"):
            continue
        complete = (movie["segment"] == before["segment"] + 1 and
                    after["segment"] == movie["segment"] + 1 and
                    all(x["memory_coverage"] for x in (before, movie, after)))
        drop = recovery = retained = None
        if complete:
            b = before["free_bytes"]["median"]
            low = movie["free_bytes"]["min"]
            a = after["free_bytes"]["median"]
            drop, recovery, retained = b-low, a-low, a-b
        result.append({"fmv_segment": movie["segment"], "coverage": complete,
                       "pre_gameplay_to_fmv_min_drop_bytes": drop,
                       "fmv_min_to_post_gameplay_recovery_bytes": recovery,
                       "post_minus_pre_gameplay_median_bytes": retained,
                       "research_only": True})
    return result


def compare(baseline, candidate):
    a, b = validate(baseline), validate(candidate)
    require(a["run_id"] != b["run_id"], "Compare independent runs")
    # A source image may be instrumented in both runs; never demand original
    # executable bytes. Declared labels are comparison controls, not proof.
    keys = ("title_id", "source_sha256", "environment", "ram_mb", "cpu_mhz",
            "scenario", "instrumentation")
    require(all(a["scope"][k] == b["scope"][k] for k in keys), "Comparison scope mismatch")
    require(any(a["scope"][k] != b["scope"][k] for k in
                ("candidate_sha256", "ini_sha256")), "No declared candidate/configuration change")
    require(a["scope"]["variant"] != b["scope"]["variant"], "Variant labels must differ")
    require(a["rows"] and b["rows"], "Both captures need observations")
    ar, br = a["rows"][-1], b["rows"][-1]
    require(all(ar[k] is not None and ar[k] == br[k] for k in
                ("physical_bytes", "kernel_build")), "Reported hardware unknown or different")
    sa, sb = summarize(a)["segments"], summarize(b)["segments"]
    require([x["stage"] for x in sa] == [x["stage"] for x in sb],
            "Stage sequence differs; repeat the same scenario")
    result = []
    for x,y in zip(sa,sb):
        duration_match = min(x["span_ms"],y["span_ms"]) > 0 and (
            max(x["span_ms"],y["span_ms"]) <= 1.25 * min(x["span_ms"],y["span_ms"]))
        rate_match = min(x["samples"],y["samples"]) * 1.25 >= max(x["samples"],y["samples"])
        mem = duration_match and rate_match and x["memory_coverage"] and y["memory_coverage"]
        frame = duration_match and rate_match and x["frame_coverage"] and y["frame_coverage"]
        memory_delta = y["free_bytes"]["min"] - x["free_bytes"]["min"] if mem else None
        frame_delta = y["sampled_frame_us"]["p95"] - x["sampled_frame_us"]["p95"] if frame else None
        hints = []
        if memory_delta is not None and memory_delta < -256 * 1024:
            hints.append("investigate_lower_sampled_memory_headroom")
        if frame_delta is not None and frame_delta > 2000:
            hints.append("investigate_sampled_frame_time_regression")
        if x["stage"] == "fmv" and memory_delta is not None:
            hints.append("investigate_movie_texture_and_decoder_lifetimes")
        if x["stage"] == "heavy_effects" and frame_delta is not None:
            hints.append("investigate_effect_workload_and_fence_waits")
        result.append({"stage": x["stage"], "baseline_segment": x["segment"],
            "candidate_segment": y["segment"], "memory_comparable": bool(mem),
            "frame_comparable": bool(frame), "minimum_sampled_free_delta_bytes": memory_delta,
            "sampled_p95_frame_delta_us": frame_delta, "research_hints": hints})
    return {"schema": "xbetune-companion-comparison-v1", "state": "research_only",
            "baseline_run": a["run_id"], "candidate_run": b["run_id"],
            "segments": result, "candidate_identity_verified": False,
            "patch_qualification_authorized": False, "memory_reclamation_authorized": False,
            "native_720p_verified": False, "timing_compatibility_verified": False,
            "warnings": ["Declared scenario and instrumentation are not independently verified.",
                         "Sample minima are not heap sizes; sampled p95 is not a full frame trace.",
                         "Heuristics are investigation leads only, never automatic patch approval."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--compare", type=Path, metavar="CANDIDATE")
    args = parser.parse_args(argv)
    try:
        base = load(args.capture)
        out = compare(base, load(args.compare)) if args.compare else summarize(base)
    except (OSError, CompanionError) as exc:
        parser.exit(2, f"Capture refused: {exc}\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()

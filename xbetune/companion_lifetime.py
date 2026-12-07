"""Offline proposed normalized allocation event contract, not an Xbox wire format.

Opaque allocation IDs replace raw guest pointers. Selected allocator domains
are disjoint by producer declaration only. Never sum these into physical RAM.
A missing release, truncation, or nonempty initial scope is not proof of leaks.
"""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from . import companion_capture as C
from .overlay_companion import CompanionError

SCHEMA = "xbetune-companion-allocation-events-v1"
MAX_EVENTS = 32768
MAX_FILE = 8 * 1024 * 1024
MAX_LIVE = 8192
DOMAINS = ("game", "movie_texture", "movie_decoder", "render_target",
           "depth_surface", "shadow", "streaming", "audio", "unknown")
FIELDS = {"sequence", "elapsed_ms", "kind", "allocation_id", "site_id", "requested_bytes"}


def binding(capture):
    """Digest of canonical capture data, not a cryptographic attestation."""
    return hashlib.sha256(json.dumps(C.validate(capture), sort_keys=True,
        separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def load(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_FILE + 1)
    C.require(len(raw) <= MAX_FILE, "Allocation event file exceeds limit")
    def pairs(items):
        result = {}
        for k,v in items:
            C.require(k not in result, "Duplicate JSON key")
            result[k] = v
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except CompanionError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise CompanionError("Malformed allocation event JSON") from exc


def analyze(capture, trace):
    cap = C.validate(capture)
    C.require(isinstance(trace, dict) and set(trace) == {
        "schema", "capture_sha256", "initial_empty", "complete", "dropped_events",
        "sites", "events"} and trace["schema"] == SCHEMA, "Unsupported allocation trace")
    C.require(trace["capture_sha256"] == binding(cap), "Allocation trace capture mismatch")
    C.require(type(trace["initial_empty"]) is bool and type(trace["complete"]) is bool
              and C.uint(trace["dropped_events"]), "Invalid trace status")
    sites = trace["sites"]
    C.require(isinstance(sites, list) and 0 < len(sites) <= 256, "Invalid site inventory")
    manifest = {}
    for site in sites:
        C.require(isinstance(site, dict) and set(site) == {"site_id","domain","label"}
                  and C.uint(site["site_id"], 65535) and site["site_id"] > 0
                  and site["domain"] in DOMAINS and C.tag(site["label"]),
                  "Invalid allocation site")
        C.require(site["site_id"] not in manifest, "Duplicate allocation site")
        manifest[site["site_id"]] = site
    events = trace["events"]
    C.require(isinstance(events, list) and len(events) <= MAX_EVENTS, "Allocation event limit")
    C.require(bool(cap["rows"]), "Allocation trace needs a nonempty capture")
    windows = [(group[0]["elapsed_ms"], group[-1]["elapsed_ms"],
                group[0]["stage"], group[0]["segment"]) for group in C._segments(cap)]
    starts = [w[0] for w in windows]
    ends = [w[1] for w in windows]
    def stage_at(t):
        # Sorted, non-overlapping interiors: logarithmic lookup even at the
        # maximum number of segments. Shared endpoints remain ambiguous.
        first, stop = bisect_left(ends,t), bisect_right(starts,t)
        return (windows[first][2],windows[first][3]) if stop-first == 1 else (None,None)
    live = {}
    stats = defaultdict(lambda: {"allocations":0,"failed":0,"released":0,
        "current_requested_bytes":0,"peak_requested_bytes":0,
        "longest_observed_lifetime_ms":None,"cross_stage_releases":0,
        "fmv_started_requested_bytes":0,"fmv_completed_requested_bytes":0,
        "fmv_peak_requested_bytes":0})
    faults = set()
    if not trace["initial_empty"]: faults.add("unknown_initial_live_set")
    if not trace["complete"] or cap["end_state"] != "finished": faults.add("incomplete_capture")
    if trace["dropped_events"]: faults.add("producer_event_loss")
    if not events: faults.add("no_events")
    prev_seq = -1
    prev_time = 0
    last_alloc_id = 0
    global_live = global_peak = 0
    fmv_live = defaultdict(int)
    for e in events:
        C.require(isinstance(e, dict) and set(e) == FIELDS, "Invalid allocation event")
        seq,t,kind,aid,sid,size = (e[k] for k in ("sequence","elapsed_ms","kind",
                                                "allocation_id","site_id","requested_bytes"))
        C.require(C.uint(seq) and seq > prev_seq and C.uint(t,C.MAX_MS) and t >= prev_time
                  and t <= cap["rows"][-1]["elapsed_ms"] and kind in ("allocate","failed","release")
                  and C.uint(aid) and C.uint(sid,65535) and C.uint(size),
                  "Invalid allocation event counters")
        if seq != prev_seq+1: faults.add("sequence_gap")
        prev_seq,prev_time = seq,t
        stage,segment = stage_at(t)
        if kind in ("allocate","failed"):
            C.require(sid in manifest, "Unknown allocation site")
            row = stats[sid]
            if kind == "failed":
                C.require(aid == 0, "Failed allocation must have zero ID")
                row["failed"] += 1
                continue
            # Monotonic IDs prohibit reuse even after release; no pointer export.
            C.require(aid > last_alloc_id, "Allocation ID reused or out of order")
            last_alloc_id = aid
            C.require(len(live) < MAX_LIVE, "Live allocation bound exceeded")
            live[aid] = (sid,size,t,stage,segment)
            row["allocations"] += 1
            row["current_requested_bytes"] += size
            row["peak_requested_bytes"] = max(row["peak_requested_bytes"],row["current_requested_bytes"])
            global_live += size
            global_peak = max(global_peak,global_live)
            if stage == "fmv":
                row["fmv_started_requested_bytes"] += size
                fmv_live[(sid,segment)] += size
                row["fmv_peak_requested_bytes"] = max(row["fmv_peak_requested_bytes"],fmv_live[(sid,segment)])
        else:
            # release identifies the successful allocation, not an arbitrary site.
            C.require(aid > 0 and sid == 0 and size == 0, "Invalid release shape")
            prior = live.pop(aid,None)
            if prior is None:
                faults.add("unmatched_release")
                continue
            sid,size,start,origin,origin_segment = prior
            row = stats[sid]
            row["released"] += 1
            row["current_requested_bytes"] -= size
            global_live -= size
            row["longest_observed_lifetime_ms"] = max(row["longest_observed_lifetime_ms"] or 0,t-start)
            if origin_segment is not None and segment is not None and origin_segment != segment:
                row["cross_stage_releases"] += 1
            if origin == "fmv":
                fmv_live[(sid,origin_segment)] -= size
                row["fmv_completed_requested_bytes"] += size
    valid = not faults
    rows = []
    for sid,row in sorted(stats.items()):
        result = {**manifest[sid], **row}
        if not valid:
            for k in ("current_requested_bytes","peak_requested_bytes","longest_observed_lifetime_ms",
                      "fmv_peak_requested_bytes"):
                result[k] = None
        rows.append(result)
    return {"schema":"xbetune-companion-allocation-research-v1","run_id":cap["run_id"],
            "capture_sha256":binding(cap),"scope_consistent":valid,"faults":sorted(faults),
            "events":len(events),"sites":rows,
            "observed_live_requested_bytes":global_live if valid else None,
            "observed_peak_requested_bytes":global_peak if valid else None,
            "unreleased_at_capture_end":len(live) if valid else None,
            "candidate_identity_verified":False,"physical_memory_verified":False,
            "leak_verified":False,"memory_reclamation_authorized":False}

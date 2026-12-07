"""Interpret passive synchronization timing without inventing GPU busy time.

The existing probe publishes only the latest matched interval and cumulative
counts. Polling does not reconstruct a contiguous frame trace. Never turn
cycles into seconds without an independently established clock rate.
"""
import argparse
import json
from pathlib import Path
from statistics import median
from .frame_timing_probe import clean
from .reports import hashval

MAX_SNAPSHOTS=256
MAX_FILE_BYTES=2*1024*1024
COUNTERS=("presentation_entries","original_wait_returns","matched_intervals","rejected_intervals")
STAGES=("startup","menu","loading","gameplay","fmv","heavy_effects","pause","mission_end","other")

def single(sample):
    v=clean(sample)
    if not v or v["fault_flags"] or v["boundary_entries"]!=1 or not v["matched_intervals"]:return None
    interval=v["last_presentation_interval_ticks"]
    wait=v["last_original_wait_ticks"]
    return {"selected_wait_fraction":wait/interval,
        "classification":"selected_wait_dominant" if wait*4>=interval*3 else
            "selected_wait_minor" if wait*4<=interval else "selected_wait_mixed",
        "presentation_interval_ticks":interval,"selected_wait_ticks":wait,
        "other_elapsed_ticks":interval-wait,
        "scope":"last_matched_presentation_entry_interval",
        "gpu_busy_time_verified":False,"display_fps_verified":False,
        "simulation_timing_verified":False}

def profile(rows,*,source,patched,same_run_attested=False):
    """Chronological host annotations and original validated stage samples.

    A first poll establishes a baseline, not a new interval. Retain only a
    newly matched latest interval per poll. Track missed matches separately
    from probe-rejected intervals. The returned profile is research only.
    """
    if not hashval(source) or not hashval(patched) or source==patched or same_run_attested is not True:
        raise ValueError("Exact diagnostic identity and same-run attestation required")
    if not isinstance(rows,list) or not 2<=len(rows)<=MAX_SNAPSHOTS:
        raise ValueError("Expected 2–256 ordered snapshots")
    previous=None
    result=[]
    missed=rejected=0
    faults=[]
    segment=-1
    last_stage=None
    for row in rows:
        if not isinstance(row,dict) or row.get("stage") not in STAGES:
            raise ValueError("Invalid stage annotation")
        sample=row.get("sample")
        if (not isinstance(sample,dict) or sample.get("schema")!="xbetune-stage-sample-v1"
                or sample.get("source_sha256")!=source or sample.get("patched_sha256")!=patched):
            raise ValueError("Snapshot identity mismatch")
        v=clean(sample)
        if not v:raise ValueError("Invalid timing snapshot")
        stage=row["stage"]
        if stage!=last_stage:segment+=1
        if v["fault_flags"]:
            faults.append("probe_fault");break
        if v["boundary_entries"]!=1 and v["matched_intervals"]:
            faults.append("invalid_device_boundary");break
        if previous is None:
            previous=v;last_stage=stage;continue
        if v["boundary_entries"]!=previous["boundary_entries"] or any(v[k]<previous[k] for k in COUNTERS):
            faults.append("counter_reset_or_device_boundary");break
        delta=v["matched_intervals"]-previous["matched_intervals"]
        lost=v["rejected_intervals"]-previous["rejected_intervals"]
        rejected+=lost
        if not delta and any(v[k]!=previous[k] for k in ("last_presentation_interval_ticks","last_original_wait_ticks")):
            faults.append("unchanged_match_counter_changed_values");break
        if delta:
            missed+=delta-1
            # A poll that crosses a host stage boundary cannot locate the
            # latest match on either side. Do not label it as the new stage.
            if stage==last_stage:
                result.append({"stage":stage,"segment":segment,**single(v)})
            else:missed+=1
        previous=v;last_stage=stage
    summaries=[]
    for seg in sorted({r["segment"] for r in result}):
        group=[r for r in result if r["segment"]==seg]
        fractions=[r["selected_wait_fraction"] for r in group]
        dominant=sum(v>=.75 for v in fractions)
        classification=("repeat_wait_dominance_lead" if len(group)>=5 and dominant*5>=len(group)*4
                        else "repeat_minor_wait_lead" if len(group)>=5 and sum(v<=.25 for v in fractions)*5>=len(group)*4
                        else "mixed_or_insufficient_observations")
        summaries.append({"segment":seg,"stage":group[0]["stage"],"sampled_intervals":len(group),
            "median_selected_wait_fraction":median(fractions),"dominant_wait_samples":dominant,
            "classification":classification if not faults else "invalidated"})
    return {"schema":"xbetune-sync-research-v1","source_sha256":source,"patched_sha256":patched,
        "scope":"operator_attested_selected_latest_matched_intervals",
        "faults":faults,"unobserved_matched_intervals":missed,"rejected_intervals":rejected,
        "observations":result,"segments":summaries,
        "gpu_busy_time_verified":False,"display_fps_verified":False,
        "simulation_timing_verified":False,"patch_qualification_authorized":False,
        "note":"Selected CPU elapsed wait, not GPU work; missing intervals and host stage transitions limit inference."}

def guidance(sample):
    r=single(sample)
    if not r:return None
    if r["classification"]=="selected_wait_dominant":
        return ("Selected synchronization wait occupied at least 75% of the last matched interval.",
                "Repeat equivalent scenes; inspect GPU queue, original wait purpose and workload. Never remove a wait from this observation.")
    if r["classification"]=="selected_wait_minor":
        return ("Selected synchronization wait occupied at most 25% of the last matched interval.",
                "Inspect other CPU, streaming, simulation and graphics work. Other waits may be unobserved.")
    return ("Selected synchronization wait contributed to the last matched interval.",
            "Repeat equivalent gameplay and effects scenes before attributing the bottleneck.")


def load_profile(path):
    with Path(path).open("rb") as stream:
        raw=stream.read(MAX_FILE_BYTES+1)
    if len(raw)>MAX_FILE_BYTES:raise ValueError("Timing profile exceeds file limit")
    def pairs(items):
        out={}
        for k,v in items:
            if k in out:raise ValueError("Duplicate JSON key")
            out[k]=v
        return out
    try:
        d=json.loads(raw,object_pairs_hook=pairs)
    except (UnicodeError,RecursionError) as exc:
        raise ValueError("Invalid timing JSON") from exc
    if not isinstance(d,dict) or set(d)!={"source_sha256","patched_sha256","same_run_attested","rows"}:
        raise ValueError("Invalid timing profile fields")
    return profile(d["rows"],source=d["source_sha256"],patched=d["patched_sha256"],
                   same_run_attested=d["same_run_attested"])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile",type=Path)
    args=parser.parse_args(argv)
    try:result=load_profile(args.profile)
    except (OSError,ValueError) as exc:parser.exit(2,f"Timing profile refused: {exc}\n")
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()

"""Scoped ledger checkpoints, with operator-attested continuity.

No new instrumentation, pointer reads or automatic reclamation. Stage labels
are supplied by the tester, not inferred from timing. Monotonic counters
can detect some restarts but cannot authenticate a continuous title run.
"""
from datetime import datetime
from .reports import clean_memory_ledger,hashval

STAGES=("startup","intro","menu","gameplay","transition","fmv","after_fmv","unknown")
LIMIT=12
SCHEMA="xbetune-memory-checkpoints-v1"
MONOTONIC=("events","allocation_returns","null_returns","release_returns","matched_releases","observed_peak_requested_bytes")

def clean_rows(rows):
    if not isinstance(rows,list) or not 1<=len(rows)<=LIMIT:return None
    out=[];previous=None
    for row in rows:
        if not isinstance(row,dict) or row.get("stage") not in STAGES:return None
        s=clean_memory_ledger(row.get("ledger"))
        if s is None or s["fault_flags"]:return None
        if previous is not None:
            if s["allocator_ordinal"]!=previous["allocator_ordinal"] or any(s[k]<previous[k] for k in MONOTONIC):return None
            if s["events"]==previous["events"] and s!=previous:return None
            if previous["longest_completed_tsc_ticks"] is not None and (s["longest_completed_tsc_ticks"] is None or s["longest_completed_tsc_ticks"]<previous["longest_completed_tsc_ticks"]):return None
        previous=s;out.append({"stage":row["stage"],"ledger":s})
    return out

def summary(rows):
    clean=clean_rows(rows)
    if clean is None:return None
    ledgers=[r["ledger"] for r in clean]
    values=[s["observed_current_requested_bytes"] for s in ledgers]
    drops=[max(0,a-b) for a,b in zip(values,values[1:])]
    intervals=[]
    for a,b in zip(clean,clean[1:]):
        x,y=a["ledger"],b["ledger"]
        intervals.append({"from_stage":a["stage"],"to_stage":b["stage"],
            "requested_bytes_delta":y["observed_current_requested_bytes"]-x["observed_current_requested_bytes"],
            "peak_increase_bytes":y["observed_peak_requested_bytes"]-x["observed_peak_requested_bytes"],
            "null_returns_delta":y["null_returns"]-x["null_returns"],
            "matched_releases_delta":y["matched_releases"]-x["matched_releases"]})
    return {"checkpoints":len(clean),"stages":list(dict.fromkeys(r["stage"] for r in clean)),
            "minimum_sampled_requested_bytes":min(values),"maximum_sampled_requested_bytes":max(values),
            "last_requested_bytes":values[-1],"observed_peak_requested_bytes":ledgers[-1]["observed_peak_requested_bytes"],
            "largest_sampled_decrease_bytes":max(drops,default=0),
            "intervals":intervals,"initial_null_returns":ledgers[0]["null_returns"],
            "allocation_returns_delta":ledgers[-1]["allocation_returns"]-ledgers[0]["allocation_returns"],
            "matched_releases_delta":ledgers[-1]["matched_releases"]-ledgers[0]["matched_releases"]}

def clean_profile(profile,patched_sha256):
    if not isinstance(profile,dict) or profile.get("schema")!=SCHEMA or profile.get("same_run_attested") is not True or not hashval(patched_sha256) or profile.get("patched_sha256")!=patched_sha256:return None
    rows=clean_rows(profile.get("rows"))
    if rows is None:return None
    # Derive the aggregate; never trust caller-provided totals or extra data.
    result={"schema":SCHEMA,"patched_sha256":patched_sha256,"same_run_attested":True,"rows":rows,"summary":summary(rows)}
    if "debug_configuration" in profile:
        from .debug_configuration import clean
        scope=clean(profile["debug_configuration"],patched_sha256)
        if scope is None:return None
        result["debug_configuration"]=scope
    return result

def append(profile,sample,stage,*,same_run_attested=False):
    if same_run_attested is not True or stage not in STAGES:raise ValueError("Confirm the same uninterrupted game run and select a checkpoint")
    if not isinstance(sample,dict) or sample.get("schema")!="xbetune-stage-sample-v1" or not hashval(sample.get("patched_sha256")):raise ValueError("Invalid ledger capture identity")
    s=clean_memory_ledger(sample)
    if s is None or s["fault_flags"]:raise ValueError("Memory ledger is invalid or faulted; start a new diagnostic run")
    sha=sample["patched_sha256"]
    scope=None
    if "debug_configuration" in sample:
        from .debug_configuration import clean
        scope=clean(sample["debug_configuration"],sha)
        if scope is None:raise ValueError("Invalid configuration scope")
    if profile is not None:
        old=clean_profile(profile,sha)
        if old is None:raise ValueError("Checkpoint session does not match this instrumented game")
        if old.get("debug_configuration")!=scope:raise ValueError("INI revision or executable path differs; start a new run")
        rows=old["rows"]
    else:rows=[]
    candidate={"schema":SCHEMA,"patched_sha256":sha,"same_run_attested":True,"rows":rows+[{"stage":stage,"ledger":s}]}
    if scope is not None:candidate["debug_configuration"]=scope
    result=clean_profile(candidate,sha)
    if result is None:raise ValueError("Checkpoint limit reached or ledger counters regressed; begin a new run")
    return result

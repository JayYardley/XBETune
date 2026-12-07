"""Deterministic bounded original-mode experiment scheduling.

Each experiment remains an independent original-relative patch. Working
groups are retained even if a later trial fails. No additive RAM claim.
"""
PAGE=4096
MIN_CUT=256*1024
MAX_TRIALS=4
MAX_TOTAL_TRIALS=12

def budget(memory):
    start=memory.get("optimization_generation_start",0)
    if type(start)!=int or start<0:start=0
    # Root-pool ladders may need more than four tests to reach the measured
    # ceiling. Other methods retain their existing per-generation budget.
    extra=4 if memory.get("runtime_tagged_pool_trial_count",0)>0 else 0
    return min(MAX_TOTAL_TRIALS,start+MAX_TRIALS+extra)

def capacities(cap,first):
    if type(cap)!=int or type(first)!=int or not 0<first<cap or cap%PAGE or first%PAGE:return ()
    delta=cap-first
    return tuple(dict.fromkeys(cap-cut for d in (1,2,4) if (cut:=delta//d//PAGE*PAGE)>=MIN_CUT))

def eligible(rows,tried,plan_hash,*,family_preferences=None):
    """Prefer independent families, then bounded measured capacity escalation.

    A working capacity is retained as fallback; a failed larger capacity
    reduction is an upper bound on further experiments in that family.
    Only explicitly measured capacity candidates may escalate. Legacy
    records and other graphics settings keep one-working-family semantics.
    """
    done={t.get("plan_sha256") for t in tried}
    retained=retained_working(tried)
    good={t.get("family") for t in retained if t.get("family")}
    failed={t.get("family") for t in tried if t.get("outcome")!="works" and t.get("family")}
    def admissible(r):
        if plan_hash(r["experiment"].recipes) in done:return False
        family=r.get("family")
        cut=r.get("capacity_cut_bytes")
        if not (type(cut)==int and cut>=MIN_CUT and r.get("measured_capacity_ladder") is True):
            return family not in good
        history=[t for t in tried if t.get("family")==family]
        # Do not guess the numeric ordering of old reports.
        if any(type(t.get("capacity_cut_bytes"))!=int or t["capacity_cut_bytes"]<MIN_CUT for t in history):
            return family not in good
        working=max((t["capacity_cut_bytes"] for t in retained if t.get("family")==family),default=0)
        bad=min((t["capacity_cut_bytes"] for t in history if t.get("outcome")!="works"),default=2**31)
        return working<cut<bad
    pending=[r for r in rows if admissible(r)]
    preferences=family_preferences or {}
    def priority(r):
        family=r.get("family");cut=r.get("capacity_cut_bytes")
        measured=r.get("measured_capacity_ladder") is True and type(cut)==int
        # Start with the smallest measured cut, move up only when it works.
        # Keep independent methods before repeats; preserve existing order for
        # older linear arena and unrelated graphics trials.
        rank=cut if measured else r.get("retry_rank",0)
        return (family in failed or family in good,0 if set(r["experiment"].touched)&{"arena_capacity","tagged_pool_capacity"} else 1,-preferences.get(family,0),rank)
    return sorted(pending,key=priority)

def terminal(tried):
    if retained_working(tried):return "tested_working"
    return "trials_exhausted" if tried else "no_supported_optimization"

def effective_trials(memory,history=(),qualification=()):
    """Conservatively revoke earlier working original-mode exact builds.
    
    An HD failure alone must NOT condemn its embedded heap group. Only a
    failed re-test of the exact standalone patched SHA can revoke it here.
    No cross-title or cross-configuration inference; callers supply one
    session's history. No changes to underlying historical records.
    """
    failed={"freeze","crash","black_screen"}
    rejected={r.get("sha256") for r in (*history,*qualification)
              if r.get("outcome") in failed and isinstance(r.get("sha256"),str)
              and len(r["sha256"])==64}
    # A specific FMV failure on the same standalone executable also revokes
    # its reported compatibility. Do not infer failure from a combined HD SHA.
    fmv_failed={r.get("sha256") for r in (*history,*qualification)
                if r.get("outcome") in ("black_screen","freeze","crash","distorted","hud","fmv","slow","no_improvement")}
    return [{**t,"outcome":"freeze","revoked_by_exact_retest":True}
            if t.get("outcome")=="works" and (t.get("patched_sha256") in rejected or (t.get("settings")==["fmv_native_format"] and t.get("patched_sha256") in fmv_failed))
            else t for t in memory.get("optimization_trials",[])]

def retained_working(tried):
    """A known failed measured cut bounds the family even if a previous
    partial test marked that cut (or a larger cut) as working."""
    bad_hashes={t["plan_sha256"] for t in tried if t.get("outcome")!="works" and t.get("plan_sha256")}
    bounds={}
    for t in tried:
        family=t.get("family");cut=t.get("capacity_cut_bytes")
        if family and type(cut)==int and cut>=MIN_CUT and t.get("outcome")!="works":
            bounds[family]=min(cut,bounds.get(family,cut))
    return [t for t in tried if t.get("outcome")=="works"
            and t.get("plan_sha256") not in bad_hashes
            and not (t.get("family") in bounds and type(t.get("capacity_cut_bytes"))==int
                     and t["capacity_cut_bytes"]>=bounds[t["family"]])]

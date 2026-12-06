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
    return min(MAX_TOTAL_TRIALS,start+MAX_TRIALS)

def capacities(cap,first):
    if type(cap)!=int or type(first)!=int or not 0<first<cap or cap%PAGE or first%PAGE:return ()
    delta=cap-first
    return tuple(dict.fromkeys(cap-cut for d in (1,2,4) if (cut:=delta//d//PAGE*PAGE)>=MIN_CUT))

def eligible(rows,tried,plan_hash):
    """One working variant per independent family, with smaller retries.

    Older trial records lack a family. Their exact plan remains deduplicated,
    but we do not infer that unrelated arena sites share ownership.
    """
    done={t.get("plan_sha256") for t in tried}
    good={t.get("family") for t in tried if t.get("outcome")=="works" and t.get("family")}
    failed={t.get("family") for t in tried if t.get("outcome")!="works" and t.get("family")}
    pending=[r for r in rows if plan_hash(r["experiment"].recipes) not in done and r.get("family") not in good]
    # Independent savings before repeated attempts, but preserve arena-first
    # ordering within each pass. Never repeat a known working family.
    return sorted(pending,key=lambda r:(r.get("family") in failed,0 if set(r["experiment"].touched)&{"arena_capacity","tagged_pool_capacity"} else 1,r.get("retry_rank",0)))

def terminal(tried):
    if any(t.get("outcome")=="works" for t in tried):return "tested_working"
    return "trials_exhausted" if tried else "no_supported_optimization"

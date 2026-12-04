"""Matched original-mode A/B comparison, using externally measured free pages.

No physical page collection, inference from virtual mappings, or automatic
720p authorization. Exact local binaries are checked; observations and test
conditions are operator-attested, not cryptographically authenticated.
"""
from pathlib import Path
from . import arena_capacity,arena_multi,heap_reduction,reports
from .allocation_lifetime import exact_call
from .patch import Recipe
from .runtime_graphics import checked_session,u32
from .xbe import Xbe

STAGES=heap_reduction.STAGES
RUNS=2
PAGE=4096
RESULTS=("works","black_screen","freeze","crash","distorted","slow","hud","fmv","unknown")
METHODS=("kernel_physical_pages","external_physical_pages")

def identity(x,res,manifest_path,*,with_recipes=False):
    p=Path(manifest_path);m=heap_reduction.load_json(p)
    if m.get("stage")=="multi-arena-reduction-only":
        from .multi_arena import identity as combined_identity
        return combined_identity(x,res,p,with_recipes=with_recipes)
    if res.xbe.sha256()!=x.sha256() or m.get("schema")!="xbetune-lab-v1" or m.get("stage")!="arena-reduction-only" or m.get("source_sha256")!=x.sha256() or m.get("target_resolution")!=[] or m.get("active_mode")!="original":
        raise ValueError("Select the isolated heap-only manifest for the scanned original")
    name=m.get("output_filename")
    if not isinstance(name,str) or not name or Path(name).name!=name or any(c in name for c in ("/","\\",":")) or name in (".",".."):
        raise ValueError("Invalid reduced executable filename")
    reduced=Xbe.load(str(p.with_name(name)))
    if reduced.sha256()!=m.get("patched_sha256"):raise ValueError("Reduced executable hash mismatch")
    plan=m.get("heap_reduction_plan")
    if not isinstance(plan,dict) or plan.get("source_sha256")!=x.sha256() or plan.get("schema")!="xbetune-heap-reduction-plan-v1" or plan.get("status")!="review_only":
        raise ValueError("Missing isolated reduction plan")
    cap,new,nominal,ram=(plan.get(k) for k in ("capacity_bytes","proposed_test_capacity_bytes","nominal_capacity_reduction_bytes","ram_mib"))
    if any(type(v)!=int for v in (cap,new,nominal,ram)) or ram not in (64,128,256) or m.get("ram_mb")!=ram or not 0<new<cap<=ram*1048576 or cap%PAGE or new%PAGE or nominal!=cap-new or nominal>cap//8:
        raise ValueError("Invalid capacity reduction metadata")
    arenas,limited=arena_capacity.scan(x,res)
    if limited:raise ValueError("Original arena scan incomplete")
    candidates=[]
    for a,pairs in arena_multi.groups(x,res):
        key=f"arena-reduction-{a.call:x}"
        if m.get("patch_ids")!=[key+"-size",key+"-end"] or a not in arenas or a.capacity!=cap:continue
        ins=res.disasm_function(a.call)
        i=next((i for i,v in enumerate(ins) if v[0]==a.call),-1)
        if i<1 or i+4>=len(ins) or not exact_call(x,ins[i],165):continue
        seq=ins[i-1:i+5]
        if not arena_capacity.adjacent(seq,res.branch_destinations,allow_first=True):continue
        old=u32(cap);replacement=u32(new);size_va=seq[0][0];extent_va=seq[4][0]
        if x.read_va(size_va,5)!=b"\x68"+old or x.read_va(extent_va,6)!=b"\x8d\x88"+old:continue
        recipes=[Recipe(key+"-size","Reduce contiguous backing request",size_va+1,old,replacement,category="arena reduction experiment",group=key,depends_on=[key+"-end"]),
                 Recipe(key+"-end","Reduce matching exclusive-end extent",extent_va+2,old,replacement,category="arena reduction experiment",group=key,depends_on=[key+"-size"])]
        if reports.plan_hash(recipes)==m.get("plan_sha256") and checked_session(x,recipes).xbe.sha256()==reduced.sha256():candidates.append((a,recipes))
    if len(candidates)!=1:raise ValueError("Reduced executable cannot be reproduced as the exact isolated two-site change")
    delta=plan.get("estimated_extra_video_bytes")
    if type(delta)!=int or not 0<delta<=256*1048576:raise ValueError("Invalid estimated video cost")
    ids={"source_sha256":x.sha256(),"patched_sha256":reduced.sha256(),"ram_mib":ram,
            "nominal_reduction_bytes":nominal,"estimated_extra_video_bytes":delta}
    return (ids,reduced,tuple(candidates[0][1])) if with_recipes else ids

def compare(ids,rows,*,method,environment,attested=False):
    if attested is not True:raise ValueError("Confirm matching hardware, original video mode, game state, measurement method and repeated runs")
    if method not in METHODS or environment not in ("original_xbox","xemu"):raise ValueError("Choose a physical-page measurement method and test environment")
    ram=ids.get("ram_mib");nominal=ids.get("nominal_reduction_bytes");delta=ids.get("estimated_extra_video_bytes")
    if not reports.hashval(ids.get("source_sha256")) or not reports.hashval(ids.get("patched_sha256")) or ids["source_sha256"]==ids["patched_sha256"] or type(ram)!=int or ram not in (64,128,256) or type(nominal)!=int or nominal<=0 or nominal%PAGE or nominal>ram*1048576//8 or type(delta)!=int or not 0<delta<=256*1048576:
        raise ValueError("Invalid comparison identity")
    if not isinstance(rows,list) or len(rows)!=RUNS*len(STAGES):raise ValueError("Two complete matched runs are required")
    total=ram*1048576//PAGE;clean=[];deltas=[];fail=False;incomplete=False
    for i,row in enumerate(rows):
        if not isinstance(row,dict) or type(row.get("run"))!=int or row["run"]!=i//len(STAGES)+1 or row.get("stage")!=STAGES[i%len(STAGES)]:
            raise ValueError("Missing or out-of-order checkpoint")
        a,b=row.get("original_free_pages"),row.get("reduced_free_pages")
        ao,bo=row.get("original_outcome"),row.get("reduced_outcome")
        if ao not in RESULTS or bo not in RESULTS:raise ValueError("Invalid checkpoint outcome")
        if any(v is not None and (type(v)!=int or not 0<=v<=total) for v in (a,b)):
            raise ValueError("Physical available-page count outside installed RAM")
        if any(v not in ("works","unknown") for v in (ao,bo)):fail=True
        if ao=="unknown" or bo=="unknown" or a is None or b is None:incomplete=True
        measured=(b-a)*PAGE if a is not None and b is not None and ao==bo=="works" else None
        if measured is not None:deltas.append(measured)
        clean.append({"run":row["run"],"stage":row["stage"],"original_free_pages":a,"reduced_free_pages":b,
                      "original_outcome":ao,"reduced_outcome":bo,"observed_delta_bytes":measured})
    if fail:status="compatibility_failure"
    elif incomplete:status="incomplete_evidence"
    elif min(deltas)<=0:status="no_consistent_recovery"
    elif min(deltas)<delta:status="partial_observed_recovery"
    else:status="review_hd_experiment"
    return {"schema":"xbetune-heap-comparison-v1",**{k:ids[k] for k in ("source_sha256","patched_sha256","ram_mib","nominal_reduction_bytes","estimated_extra_video_bytes")},
            "environment":environment,"method":method,"rows":clean,"status":status,
            "minimum_observed_delta_bytes":min(deltas) if deltas else None,
            "maximum_observed_delta_bytes":max(deltas) if deltas else None,
            "all_checkpoints_worked":not fail and not incomplete,
            "warning":"Self-reported physical available-page differences at matched checkpoints, not proven causal recovery or contiguous capacity. Unknown paths and untested peaks remain. No automatic 720p approval or patch."}

def describe(c):
    labels={"compatibility_failure":"A checkpoint failed. Do not advance.",
            "incomplete_evidence":"Missing observations. Complete the comparison before advancing.",
            "no_consistent_recovery":"No consistent positive physical-page difference.",
            "partial_observed_recovery":"Positive differences at all checkpoints, below estimated extra 720p demand.",
            "review_hd_experiment":"All checkpoint differences cover the estimated extra 720p demand; review a separate HD experiment."}
    def fmt(v):return "Not measured" if v is None else f"{v/1048576:+.3f} MiB"
    return "\n".join([labels[c["status"]],
        f"Nominal reduction: {fmt(c['nominal_reduction_bytes'])}",
        f"Lowest measured difference: {fmt(c['minimum_observed_delta_bytes'])}",
        f"Highest measured difference: {fmt(c['maximum_observed_delta_bytes'])}",
        f"Estimated extra video demand: {fmt(c['estimated_extra_video_bytes'])}",""]+
        [f"Run {r['run']} / {r['stage']}: {r['original_outcome']} → {r['reduced_outcome']}; {fmt(r['observed_delta_bytes'])}" for r in c["rows"]]+["",c["warning"]])

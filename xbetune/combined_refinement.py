"""Bounded follow-up to an exact failed combined heap + display experiment.

Keep every original combined recipe, including the heap capacity. Only
recognized backbuffer-count or multisampling reductions are considered.
An independent scan of the isolated heap copy must produce the same
graphics edits. No arbitrary heap reduction, automatic promotion or
assumption that the failure was caused by memory pressure.
"""
from dataclasses import replace
from . import memory_recovery as M,test_lab as L,heap_comparison as C,arena_capacity
from .analysis import Analyzer
from .runtime_graphics import checked_session
from .reports import plan_hash
from .patch import PatchError

BASE="arena-reduction-display-720p"
PREFIX=BASE+"-lean-"
FAILURES={"black_screen","freeze","crash","slow","fmv"}

def eligible(s):
    history=s.get("history",[])
    last=history[-1] if history else {}
    return (s.get("phase")=="exhausted" and s.get("hardware_confirmed") is True
        and s.get("hardware",{}).get("environment")=="original_xbox"
        and last.get("outcome") in FAILURES
        and (last.get("stage")==BASE or str(last.get("stage","")).startswith(PREFIX))
        and sum(str(v.get("stage","")).startswith(PREFIX) for v in history)<3)

def choose(options,history):
    """One change first; combined option only after both singles failed."""
    tested={v["key"]:v["outcome"] for v in history}
    singles=[(n,e) for n,e in options if n==1]
    pending=[e for _,e in singles if "plan:"+plan_hash(e.recipes) not in tested]
    if pending:return max(pending,key=lambda e:e.estimated_color_savings_bytes or 0)
    if len(singles)!=2 or not all(tested.get("plan:"+plan_hash(e.recipes)) in FAILURES for _,e in singles):return None
    pending=[e for n,e in options if n==2 and "plan:"+plan_hash(e.recipes) not in tested]
    return max(pending,key=lambda e:e.estimated_color_savings_bytes or 0) if pending else None

def variants(x,res,manifest,parent,ram):
    _,reduced,heap=C.identity(x,res,manifest,with_recipes=True)
    rr=Analyzer(reduced,symbols=False).run()
    display=L.experiments(res,ram_mb=ram,active_mode="480p",cable="component")[0]
    second=L.experiments(rr,ram_mb=ram,active_mode="480p",cable="component")[0]
    if plan_hash(parent.recipes)!=plan_hash(heap+display.recipes) or plan_hash(display.recipes)!=plan_hash(second.recipes):
        raise PatchError("Combined parent no longer matches the original and isolated heap plans")
    other={plan_hash(e.recipes):e for _,e in M.variants(reduced,rr,second,graduated=False)}
    before,limited=arena_capacity.scan(reduced,rr)
    if limited:raise PatchError("Incomplete arena scan")
    result=[]
    for n,e in M.variants(x,res,display,graduated=False):
        match=other.get(plan_hash(e.recipes))
        if match is None or not e.estimated_color_savings_bytes or n not in (1,2):continue
        recipes=heap+e.recipes
        suffix=plan_hash(recipes)[:16]
        candidate=replace(parent,key=PREFIX+suffix,title="Experimental combined recovery — "+e.title.removeprefix("Experimental memory recovery · "),
            recipes=recipes,touched=tuple(sorted(set(parent.touched)|set(e.touched))),
            estimated_color_savings_bytes=e.estimated_color_savings_bytes,estimated_depth_savings_bytes=e.estimated_depth_savings_bytes,
            evidence=parent.evidence+e.evidence,
            warnings=parent.warnings+("Same heap capacity; reduced recognized graphics settings only. Failure cause remains unknown.",))
        if L.preflight(x,res,candidate)[0]:continue
        trial=checked_session(x,recipes).xbe
        if trial.sha256()!=checked_session(reduced,match.recipes).xbe.sha256():continue
        after,limited2=arena_capacity.scan(trial,Analyzer(trial,symbols=False).run())
        if limited2 or before!=after:continue
        result.append((n,candidate))
    return result

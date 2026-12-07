"""Local, original-relative regression policy for the automatic planner.

Reports from another game, public cohorts, or an HD failure alone cannot
prove that a standalone memory group is defective. Reconstruct group identity
from exact recipes; apply measured-cut bounds only to the same writer family.
The policy does not invent any patch bytes or relax structural preflight.
"""
from collections import defaultdict
import struct
from .reports import plan_hash,hashval
from .memory_trial_policy import effective_trials,retained_working

FAILURES=frozenset(("black_screen","freeze","crash","distorted","hud","fmv","slow","no_improvement"))
HARD_FAILURES=frozenset(("black_screen","freeze","crash"))
MEMORY_CATEGORIES=frozenset(("original-mode tagged pool capacity","original-mode heap capacity",
    "original-mode pushbuffer memory","original-mode graphics memory","original-mode movie texture memory"))
POOL="original-mode tagged pool capacity"

def trials(s):
    memory=s.get("memory_preparation") or {}
    if memory.get("source_sha256") and s.get("source_sha256") and memory["source_sha256"]!=s["source_sha256"]:return []
    return effective_trials(memory,s.get("history",[]),s.get("qualification_results",[]))

def working_hashes(s):
    return {t["plan_sha256"] for t in retained_working(trials(s)) if hashval(t.get("plan_sha256"))}

def edits(candidate):
    if candidate.kind!="generated":return frozenset()
    return frozenset((r.va,r.expected,r.new) for r in getattr(candidate.value,"recipes",()))

def family(rows):
    return "sites:"+",".join(f"{r.va:x}:{len(r.new)}" for r in sorted(rows,key=lambda r:r.va))

def groups(candidate):
    if candidate.kind!="generated":return ()
    result=defaultdict(list)
    for r in getattr(candidate.value,"recipes",()):
        if getattr(r,"category",None) in MEMORY_CATEGORIES and r.group:
            result[(r.category,r.group)].append(r)
    return tuple(result.values())

def rejection(candidate,s):
    """Reject exact failed standalone groups and measured excessive cuts.
    
    A later failure of an HD combination alone is not a standalone result.
    Legacy unknown outcomes are not treated as numeric capacity evidence.
    """
    bad=[t for t in trials(s) if t.get("outcome") in HARD_FAILURES or (t.get("settings")==["fmv_native_format"] and t.get("outcome") in FAILURES)]
    if not bad:return None
    for rows in groups(candidate):
        key=plan_hash(rows)
        if any(t.get("plan_sha256")==key for t in bad):
            return "Contains an exact standalone memory group that failed."
        if len(rows)!=1 or rows[0].category!=POOL:continue
        r=rows[0]
        if len(r.expected)!=10 or len(r.new)!=10 or r.expected[:6]!=r.new[:6] or r.expected[:2]!=b"\xc7\x05":continue
        cut=struct.unpack("<I",r.expected[-4:])[0]-struct.unpack("<I",r.new[-4:])[0]
        if cut<=0:continue
        if any(t.get("family")==family(rows) and type(t.get("capacity_cut_bytes"))==int
               and 0<t["capacity_cut_bytes"]<=cut for t in bad):
            return "Contains a measured heap cut at or above a failed standalone capacity reduction."
    return None

def retained_parent(candidates,s):
    """Use a non-revoked prior successful plan as a preference, never a lock."""
    rows=s.get("history",[])
    failed_keys={h.get("key") for h in rows if h.get("outcome") in FAILURES}
    failed_shas={h.get("sha256") for h in (*rows,*s.get("qualification_results",[]))
                 if h.get("outcome") in FAILURES and hashval(h.get("sha256"))}
    by_key={c.key:c for c in candidates}
    for h in reversed(rows):
        if h.get("outcome")!="works" or h.get("key") in failed_keys or h.get("sha256") in failed_shas:continue
        c=by_key.get(h.get("key"))
        if c is not None and c.kind=="generated" and not rejection(c,s):return c
    return None

def retention(candidate,parent):
    if parent is None:return 0
    a,b=edits(candidate),edits(parent)
    if not a or not b:return 0
    return len(a&b)*1000//len(b)

def audit(candidates,s,selected=None):
    parent=retained_parent(candidates,s)
    blocked=[{"key":c.key,"reason":reason} for c in candidates if (reason:=rejection(c,s))]
    return {"schema":"xbetune-refinement-selection-v1","retained_parent_key":parent.key if parent else None,
        "rejected_memory_groups":blocked[:128],"rejected_count":len(blocked),
        "selected_key":selected.key if selected else None,
        "retention_permille":retention(selected,parent) if selected else None,
        "runtime_qualified":False,"note":"Local standalone regression constraints and exact edit retention; no new write authorization."}

def pool_backoff(candidate,parent,diagnosis):
    """Rank less aggressive root-pool cuts on a *related* failed HD plan.

    Only an offline pool-failure hint triggers this. This is not a new
    candidate generator, and a failure snapshot cannot establish a fatal
    instruction or invalidate unrelated standalone groups.
    """
    if not parent or not diagnosis or diagnosis.get("code")!="offline_pool_pressure":return 0
    old=[r for rs in groups(parent) for r in rs if r.category==POOL]
    if len(old)!=1:return 0
    r=old[0]
    if len(r.expected)!=10 or len(r.new)!=10 or r.expected[:6]!=r.new[:6]:return 0
    required=edits(parent)-{(r.va,r.expected,r.new)}
    if not required or not required<=edits(candidate):return 0
    current=[q for rs in groups(candidate) for q in rs if q.category==POOL]
    if not current:
        # Unmodified pool is a fallback, not a measured graphics-memory gain.
        if any(va<r.va+len(r.new) and r.va<va+len(new) for va,_,new in edits(candidate)):return 0
        return 1
    if len(current)!=1:return 0
    q=current[0]
    if q.va!=r.va or q.expected!=r.expected or len(q.new)!=10 or q.new[:6]!=q.expected[:6]:return 0
    cap=lambda a:struct.unpack("<I",a[-4:])[0]
    return 2 if cap(r.new)<cap(q.new)<cap(q.expected) else 0

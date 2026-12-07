"""Bounded direct-call timing risk inventory, not a render-only proof.

Use already decoded call graph and specific names as positive leads only.
No names, missing calls, indirect branches or incomplete graph can establish
absence of simulation side effects. Never emit recipes from this inventory.
"""
import re
from collections import deque,Counter

MAX_ROOTS=64
MAX_ROOT_SCAN_EDGES=131072
MAX_ROOT_SCAN_FUNCTIONS=65536
MAX_NODES=512
MAX_EDGES=8192
MAX_DEPTH=4
PATTERNS={
    "simulation":("updatephysics","physicsupdate","stepsimulation","simulationstep","updatesimulation","simulatestep","tickphysics"),
    "input":("xinputgetstate","readcontroller","pollinput","updateinput"),
    "animation":("updateanimation","advanceanimation","tickanimation"),
    "mission_clock":("missiontimer","missioncountdown","updatetimer","advanceclock"),
    "audio":("directsound","updateaudio","soundupdate"),
    "ai":("updateai","tickai","updatebehavior"),
    "collision":("collision","collidedetect","checkcollision"),
    "random":("random","randombits","nextrandom"),
    "streaming":("streamupdate","loadresource","readfile"),
}
def normalized(name):
    return re.sub(r"[^a-z0-9]","",(name or "").lower()) if isinstance(name,str) else ""

def categories(name):
    n=normalized(name)
    return [k for k,tokens in PATTERNS.items() if any(v in n for v in tokens)]

def inventory(res):
    funcs=getattr(res,"funcs",{}) or {}
    roots=[]
    scanned=0
    truncated=False
    for index,f in enumerate(funcs.values()):
        if index>=MAX_ROOT_SCAN_FUNCTIONS:
            truncated=True;break
        for _,target in getattr(f,"calls",()):
            if scanned>=MAX_ROOT_SCAN_EDGES:
                truncated=True;break
            scanned+=1
            dest=funcs.get(target)
            name=normalized(getattr(dest,"name",None))
            if "d3d" in name and ("present" in name or "swap" in name):
                if f.va not in roots:roots.append(f.va)
                if len(roots)>MAX_ROOTS:truncated=True;break
        if truncated:break
    queue=deque((r,0) for r in roots[:MAX_ROOTS])
    seen=set()
    counts=Counter()
    edges=unresolved=0
    while queue:
        va,depth=queue.popleft()
        if va in seen:continue
        if len(seen)>=MAX_NODES:truncated=True;break
        seen.add(va)
        f=funcs.get(va)
        if f is None:unresolved+=1;continue
        for k in categories(getattr(f,"name",None)):counts[k]+=1
        # A graphics-only name does not exempt a function from review.
        for _,target in getattr(f,"calls",()):
            edges+=1
            if edges>MAX_EDGES:truncated=True;break
            if target not in funcs:unresolved+=1;continue
            if target not in seen:
                if depth>=MAX_DEPTH:truncated=True
                else:queue.append((target,depth+1))
        if edges>MAX_EDGES:break
    return {"schema":"xbetune-simulation-risk-v1","presentation_parent_count":min(len(roots),MAX_ROOTS),
            "functions_examined":len(seen),"root_scan_edges":scanned,"direct_edges_examined":min(edges,MAX_EDGES),
            "unresolved_direct_edges":unresolved,"named_side_effect_leads":dict(counts),
            "truncated":truncated,"render_only_verified":False,
            "simulation_timing_verified":False,"automatic_timing_edit_authorized":False,
            "assessment":"mixed_domain_review_required" if counts else "insufficient_semantic_evidence",
            "note":"Direct-call names are positive leads only. Indirect calls, global writes, callers and unnamed routines remain unresolved."}

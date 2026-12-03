"""Conservative timing-loop topology and optional second observation site.

Names and decoded call edges are clues, not proof of simulation semantics.
A clock read in a backward loop does not prove a software FPS limiter.
"""
import re,struct
from .disasm import branch_target
from .patch import PatchError
from .adaptive_graphics import counter_recipes
from .engine_discovery import PlacementIndex
from .engine_experiments import storage_check

MAX_LOOP_INSNS=256
CLOCK_ORDINALS={99,126,127}
SIM_WORDS=re.compile(r"(?:^|[^a-z])(updatephysics|physicsupdate|stepsimulation|simulationstep|updatesimulation|simulatestep|tickphysics)(?:$|[^a-z])",re.I)

def loop_regions(fn,ins):
    indices={v[0]:i for i,v in enumerate(ins)}
    clocks={va for va,o,_ in fn.kernel_calls if o in CLOCK_ORDINALS}
    result=[]
    for i,(va,_,m,ops) in enumerate(ins):
        if not m.startswith("j"):continue
        dest=branch_target(m,ops);start=indices.get(dest)
        if start is None or not 0<=start<i or i-start>MAX_LOOP_INSNS:continue
        body=ins[start:i+1]
        if any(v[2] in (".byte","ret","iret") for v in body):continue
        timing=any(a in clocks or op in ("rdtsc","rdtscp") for a,_,op,_ in body)
        compare=any(op in ("cmp","test","comiss","ucomiss","fcom","fcomp") for _,_,op,_ in body)
        result.append({"start":dest,"end":va,"conditional":m!="jmp","clock_inside":timing,"comparison_inside":compare})
    return result

def simulation_sites(res,present):
    parent=res.func_at(present)
    if parent is None:return []
    ins=res.disasm_function(parent.va)
    if len(ins)>8192:return []
    loops=[v for v in loop_regions(parent,ins) if v["start"]<=present<=v["end"]]
    if not loops:return []
    result=[]
    for call,target in parent.calls:
        if call==present or not any(v["start"]<=call<=v["end"] for v in loops):continue
        callee=res.funcs.get(target);name=(callee.name or "") if callee else ""
        if not SIM_WORDS.search(name):continue
        # A specific name is still an operator-reviewed lead, never a proof.
        result.append((call,target,name))
    return sorted(set(result))

def second_counter(x,res,primary,interval):
    sites=simulation_sites(res,primary[0])
    if len(sites)!=1:raise PatchError("No unique named simulation-update call in the presentation loop")
    call,target,name=sites[0]
    if not x.section_of_va(call) or not x.section_of_va(call).flags&2:raise PatchError("Simulation call is not preloaded")
    avoid=[(primary[0],primary[0]+5),(primary[1],primary[1]+14),(primary[2],primary[2]+4),
           (interval.va,interval.va+4),(call,call+5),(target,target+1)]
    idx=PlacementIndex(res)
    for cave in idx.find(14,executable=True,exclude=avoid,limit=8):
        for data in idx.find(4,writable=True,exclude=avoid+[(cave,cave+14)],limit=8):
            try:
                # Validate storage and explicitly reject all overlaps, including
                # unchanged zero counter storage, which is not a recipe.
                spans=[(call,call+5),(cave,cave+14),(data,data+4)]
                if any(a<d and c<b for a,b in spans for c,d in avoid[:4]):continue
                storage_check(x,res,cave,14,exec=True);storage_check(x,res,data,4,write=True)
                recipes=counter_recipes(x,res,call,cave,data)
                return (call,cave,data),recipes,name
            except (PatchError,ValueError):continue
    raise PatchError("No disjoint verified storage candidate for simulation counter")

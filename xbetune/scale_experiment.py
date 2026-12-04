"""Isolated, reversible experiment with an existing backbuffer-scale API.

A factor is an API input, not an established rendering-size ratio. This
experiment does not change allocation sizes, display parameters or viewports.
The title must already have a recognized 720p-target display configuration.
"""
import struct
from pathlib import Path
from . import scale_paths as S
from .internal_resolution import pair,dimensions,overlaps
from .engine_experiments import direct_target,stack_abi
from .patch import Recipe,PatchError
from .test_lab import Experiment,save_experiment,preflight

FACTORS=(.875,.75)

def experiment(x,res,factor):
    if type(factor) not in (float,int) or factor not in FACTORS:raise PatchError("Unsupported experimental factor")
    result=S.scan(x,res)
    c=result["counts"]
    if result["truncated"] or c["scale_calls"]!=1 or c["unit_scale_pairs"]!=1:
        raise PatchError("Requires one complete recognized unit-scale call")
    row=next(r for r in result["rows"] if r["kind"]=="scale_calls")
    call=row["call_va"];fn=row["function_va"]
    candidates=[(v,sy) for v,sy in getattr(res,"symbols",{}).items() if sy.base.startswith(S.SCALE)]
    if len(candidates)!=1:raise PatchError("Ambiguous scale symbols")
    target,sy=candidates[0]
    if S.name(res,target)!=S.SCALE:raise PatchError("Unsupported scale ABI")
    refs=[(f.va,a) for f in res.funcs.values() for a,t in f.calls if t==target]
    if refs!=[(fn,call)]:raise PatchError("Scale call inventory is ambiguous")
    _,actual=direct_target(x,res,call)
    if actual!=target:raise PatchError("Scale target differs from recognized symbol")
    stack_abi(res,target,8)
    ins=res.disasm_function(fn)
    i=next((i for i,v in enumerate(ins) if v[0]==call),-1)
    joins=set(getattr(res,"branch_destinations",()))
    joins.update(t for _,_,m,o in ins if m!="call" and (t:=S.branch_target(m,o)) is not None)
    if i<2 or S.literal_pair(x,ins,i,joins)!=[1.,1.]:raise PatchError("Scale arguments changed")
    start=ins[i-2][0]
    # All instruction-interior references and alternate entry into the second
    # argument or call invalidate this two-argument experiment.
    if any(start<v<call+5 for v in joins) or any(start<v<call+5 for v in getattr(res,"xrefs",{})):
        raise PatchError("Referenced interior of scale call sequence")
    span=[(start,call+5)]
    display=[f for f in res.findings if f.category=="resolution_setup" and f.data.get("linked")]
    if not display or {dimensions(f) for f in display}!={(1280,720)}:raise PatchError("Requires a unique recognized 720p display dimension set")
    for f in display:
        sites=pair(x,f)
        if not sites or overlaps(span,sites):raise PatchError("Display dimensions are incomplete or share scale sites")
    recs=[]
    for role,v in zip(("y","x"),ins[i-2:i]):
        va=v[0]+1
        old=struct.pack("<f",1.)
        if x.read_va(va,4)!=old:raise PatchError("Scale immediate bytes changed")
        recs.append(Recipe("scale-"+role,"Set existing "+role+" scale argument to "+str(factor),va,old,struct.pack("<f",factor),
                           category="experimental backbuffer scale",group="scale-pair",depends_on=["scale-x" if role=="y" else "scale-y"]))
    return Experiment("backbuffer-scale-"+str(int(factor*1000)),"Experimental existing backbuffer scale",
        "Two existing scale arguments only; test with the same game scene and console.","ready",
        ("Unique decoded stdcall scale call, two unit float immediates, recognized 720p display dimensions.",),
        ("API factor is not a measured render-resolution ratio. Display, depth, memory allocations, HUD and gameplay require testing.",
         "Use a separate complete game copy. Do not combine with other untested edits."),tuple(recs),"speculative",("backbuffer-scale",),(1280,720))

def export(x,res,factor,out,*,ram_mb,approved=False):
    if approved is not True:raise PatchError("Explicit experimental review required")
    out=Path(out).resolve()
    if x.path:
        src=Path(x.path).resolve()
        if src.parent==out.parent or src.parent in out.parents:raise PatchError("Choose output outside original game directory")
    if ram_mb not in (64,128):raise PatchError("Select 64 or 128 MiB physical Xbox profile")
    exp=experiment(x,res,factor)
    return save_experiment(x,res,exp,out,ram_mb=ram_mb,active_mode="720p",cable="component")

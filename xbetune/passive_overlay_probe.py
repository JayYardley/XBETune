"""Isolated fallback when drawing is unavailable.

A tiny direct-call counter preserves all original arguments/flags and calls no
graphics API or kernel import. It is not a visible overlay or a startup success.
"""
from pathlib import Path
from uuid import uuid4
import json,shutil
from . import auto_pipeline as A,adaptive_graphics as G,stage_probe
from .analysis import Analyzer
from .engine_discovery import PlacementIndex
from .engine_experiments import direct_target
from .runtime_graphics import checked_session
from .patch import PatchError
from .xbe import Xbe
from .overlay_hooks import family,PRESENT

def candidates(x,res):
    seen=set()
    def add(label,call,target):
        if call in seen:return None
        try:
            _,actual=direct_target(x,res,call)
            sec=x.section_of_va(call)
            if actual!=target or not sec or not sec.flags&2 or any(call<v<call+5 for v in set(res.xrefs)|set(res.branch_destinations)):return None
        except (PatchError,ValueError):return None
        seen.add(call);return label,call,target
    from .ltcg_overlay_adapter import matches,SWAP,CALLS
    if matches(x):
        for call,_ in CALLS:
            row=add("Reviewed LTCG swap call (counter only)",call,SWAP)
            if row:yield row
    # Entry-point calls are independent of D3D symbol recognition. Only
    # selected decoded calls, not guessed function entries, are instrumented.
    f=res.funcs.get(x.entry_point)
    if f:
        for call,target in f.calls[:16]:
            row=add("Selected executable-entry call",call,target)
            if row:yield row
    for f in res.funcs.values():
        for call,target in f.calls:
            callee=res.funcs.get(target)
            if not callee:continue
            sy=res.symbols.get(target)
            name=family(getattr(sy,"name",None) or callee.name)
            label="Selected device initialization call" if name=="direct3dcreatedevice" else "Selected presentation call" if name in PRESENT else None
            if label:
                row=add(label,call,target)
                if row:yield row
                if len(seen)>=64:return

def prepare(folder,s,*,progress=lambda text:None,stopped=lambda:False,helper=None):
    if s.get("phase")!="test" or str(s["current"].get("key","")).startswith(("multi:","overlay:")):raise PatchError("Select a single clean test first")
    parent,meta=A.current_manifest(folder,s);A.validate_test_media(folder,s)
    x=Xbe.load(str(parent))
    progress("Searching for a no-drawing startup or presentation probe…")
    res=Analyzer(x,learn=False,cancel=stopped,progress=lambda stage,f:progress(stage+" "+str(int(f*100))+"%")).run()
    clean=x;workspace=None
    from .diagnostic_workspace import allocate,rebase_analysis
    from .xploder_adapter import configured_helper
    try:
        allocator=configured_helper(helper)
        progress("Allocating standard no-drawing diagnostic workspace…")
        x,e,workspace=allocate(parent,clean,[("probe-code","code",14),("probe-state","data",4)],allocator,stopped=stopped)
        res=rebase_analysis(res,clean,x)
        loc={v["name"]:v["va"] for v in e["layout"]["components"]}
    except PatchError:
        x=clean;workspace=None
    idx=PlacementIndex(res) if workspace is None else None
    for label,call,target in candidates(x,res):
        if stopped():raise PatchError("Diagnostic cancelled")
        avoid=[(call,call+5),(target,target+1)]
        for cave in ([loc["probe-code"]] if workspace else idx.find(14,executable=True,exclude=avoid,limit=8)):
            for state in ([loc["probe-state"]] if workspace else idx.find(4,writable=True,exclude=avoid+[(cave,cave+14)],limit=4)):
                try:
                    recs=G.counter_recipes(x,res,call,cave,state)
                    for va,n in ((call,5),(cave,14),(state,4)):
                        sec=x.section_of_va(va)
                        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Not preloaded")
                    trial=checked_session(x,recs)
                except (PatchError,ValueError):continue
                if stopped():raise PatchError("Diagnostic cancelled")
                directory=Path(folder)/("overlay-passive-"+uuid4().hex[:16]);directory.mkdir()
                try:
                    out=directory/"default.xbe";out.write_bytes(trial.xbe.data)
                    d=stage_probe.descriptor(x,trial.xbe,out.name,call,cave,state,"counter")
                    p=Path(str(out)+".xbetune-probe.json");p.write_text(json.dumps(d,indent=2),encoding="utf-8")
                    Path(str(out)+".xbetune-patch.json").write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
                    stage_probe.validate_descriptor(p)
                    if workspace:
                        (directory/"storage-only.xbe").write_bytes(x.data)
                        (directory/"storage-only.xbetune-workspace.json").write_text(json.dumps(workspace,indent=2),encoding="utf-8")
                    if A.digest(parent)!=clean.sha256() or A.digest(out)!=trial.xbe.sha256() or stopped():raise PatchError("Probe identity changed or cancelled")
                    return {"directory":str(directory),"label":label,"source_sha256":clean.sha256(),"patched_sha256":trial.xbe.sha256(),"storage_backend":"shared_workspace" if workspace else "legacy_padding"}
                except BaseException:
                    shutil.rmtree(directory);raise
    raise PatchError("No safely placed direct-call counter found. Clean test preserved.")

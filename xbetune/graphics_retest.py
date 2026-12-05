"""Reviewed passive graphics retests of the exact failed parent."""
from .patch import PatchError
from .runtime_graphics import checked_session
from .engine_discovery import PlacementIndex
from .xploder_adapter import shared_plan

MODES=("frame_lifecycle","surface_ledger","visibility_query","frame_timing")

def unchanged(original,parent,spans,occupied):
    for va,n in occupied:
        sec=parent.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):return False
        old=original.read_va(va,n)
        if old is None or len(old)!=n or old!=parent.read_va(va,n):return False
        if any(va<b+len(raw) and b<va+n for b,raw in spans):return False
    return True

def select(original,parent,res,spans,mode,existing=None):
    if mode not in MODES:raise PatchError("Unsupported graphics retest")
    if mode=="frame_timing":
        from . import frame_timing_probe as P
        present,wait,rows=P.identity(parent,res);call=present[0]
        info={"timing_present":present,"timing_wait":wait,"timing_boundaries":rows}
        n=len(P.payloads(call,call,present,wait,rows)[0]);d=P.SIZE
        make=lambda c,s:P.recipes(parent,res,c,s,present,wait,rows)
        occupied=P.occupied(present,wait,rows)
        name="Original presentation cadence and synchronization wait timing"
    elif mode=="visibility_query":
        from . import visibility_query_probe as P
        row,rows=P.identity(parent,res);call=row[0]
        info={"visibility_site":row,"visibility_boundaries":rows}
        n=len(P.payloads(call,call,row,rows)[0]);d=P.SIZE
        make=lambda c,s:P.recipes(parent,res,c,s,row,rows)
        occupied=P.occupied(row,rows)
        name="Original visibility query return and timestamp observation"
    elif mode=="frame_lifecycle":
        from . import frame_lifecycle_probe as P
        rows=P.sites(parent,res);call=rows[0][0]
        info={"lifecycle_sites":rows}
        n=len(P.payloads(call,call,rows)[0]);d=P.state_size(rows)
        make=lambda c,s:P.recipes(parent,res,c,s,rows,reviewed=True)
        occupied=[(a,5) for a,_,_ in rows]+[(t,16) for _,t,_ in rows]
        name="Selected target bindings, device boundaries and presentation entries"
    else:
        from . import guarded_surface_ledger as P,surface_lifetime as S
        identity=S.pair(parent,res);rows=P.boundaries(parent,res);call=identity[0]
        info=dict(zip(("release","surface_target","release_target","output_slot"),identity[1:]))
        info["ledger_boundaries"]=rows
        n=len(P.payloads(call,call,identity,rows)[0]);d=P.SIZE
        make=lambda c,s:P.recipes(parent,res,c,s,identity,rows)
        occupied=[(identity[0],5),(identity[1],5),(identity[2],16),(identity[3],16),(identity[4],4)]
        occupied.extend((a,5) for a,_,_ in rows);occupied.extend((t,16) for _,t,_ in rows)
        name="Selected surface lifetime and guarded device boundaries"
    if not unchanged(original,parent,spans,occupied):raise PatchError("Graphics probe overlaps failed-parent edits")
    shared_plan([("graphics-retest-code","code",n),("graphics-retest-state","data",d)])
    avoid=[(a,a+len(raw)) for a,raw in spans]+[(a,a+b) for a,b in occupied]
    idx=PlacementIndex(res)
    for cave in idx.find(n,executable=True,exclude=avoid,limit=6):
        for state in idx.find(d,writable=True,exclude=avoid+[(cave,cave+n)],limit=6):
            if existing is not None and any(existing.get(k)!=v for k,v in {"call":call,"cave":cave,"storage":state,**info}.items()):continue
            try:
                if not unchanged(original,parent,spans,[(cave,n),(state,d)]):continue
                recs=make(cave,state)
                if not unchanged(original,parent,spans,[(r.va,len(r.new)) for r in recs]):continue
                trial=checked_session(parent,recs)
                if any(trial.xbe.read_va(va,len(raw))!=raw for va,raw in spans):continue
                return mode,mode,name,(call,cave,state,info),trial
            except (PatchError,ValueError):continue
    raise PatchError("No isolated graphics retest storage")

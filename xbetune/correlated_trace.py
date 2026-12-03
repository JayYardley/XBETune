"""Selected allocation activity between finite presentation timestamps.

Counters are independent observations, not synchronized allocation events.
A stable-looking snapshot does not prove thread consistency or causation.
No allocation duration, memory pressure, streaming ownership or total heap
usage is inferred. All local code and data spans must be disjoint.
"""
from statistics import median
import struct
from . import presentation_trace as P,allocation_probe as A
from .allocation_inventory import inventory
from .engine_discovery import PlacementIndex
from .engine_experiments import direct_target
from .patch import PatchError

RECORD_BYTES=32
SIZE=P.HEADER+P.CAPACITY*RECORD_BYTES

def select_allocator(x,res):
    leads,truncated=inventory(x,res)
    if truncated:raise PatchError("Incomplete allocation inventory")
    for context in ("surface_link","graphics_context"):
        candidates=[v for v in leads if v.context==context and v.ordinal in A.ORDINAL_ARGS]
        if len(candidates)>1:raise PatchError("Multiple graphics allocation candidates; no unique automatic choice")
        if candidates:
            lead=candidates[0]
            _,slot,ordinal=A.import_at(x,res,lead.call)
            if ordinal!=lead.ordinal:raise PatchError("Allocation identity differs from inventory")
            return lead,slot
    raise PatchError("No uniquely recognized graphics allocation lead")

def select(x,res,skip=0):
    calls=P.presentation_calls(res)
    if len(calls)!=1:raise PatchError("No unique named presentation call")
    call=calls[0];_,target=direct_target(x,res,call)
    lead,slot=select_allocator(x,res);alloc=lead.call
    an=len(A.blob(alloc,slot,alloc,lead.ordinal))
    pn=len(P.blob(call,target,call,skip,allocation_storage=0x10000))
    idx=PlacementIndex(res)
    avoid=[(call,call+5),(target,target+1),(alloc,alloc+6),(slot,slot+4)]
    for ac in idx.find(an,executable=True,exclude=avoid,limit=4):
        for ad in idx.find(A.SAMPLE_BYTES,writable=True,exclude=avoid+[(ac,ac+an)],limit=4):
            try:ar=A.recipes(x,res,alloc,ac,ad)
            except PatchError:continue
            if any(not x.section_of_va(va) or not x.section_of_va(va).flags&2 for va in (alloc,ac,ad)):continue
            if any(alloc<v<alloc+6 for v in res.xrefs):continue
            blocked=avoid+[(ac,ac+an),(ad,ad+A.SAMPLE_BYTES)]
            for pc in idx.find(pn,executable=True,exclude=blocked,limit=4):
                for pd in idx.find(SIZE,writable=True,exclude=blocked+[(pc,pc+pn)],limit=4):
                    try:pr=P.recipes(x,res,call,pc,pd,skip,allocation_storage=ad)
                    except PatchError:continue
                    spans=[(call,call+5),(pc,pc+pn),(pd,pd+SIZE),(alloc,alloc+6),(ac,ac+an),(ad,ad+A.SAMPLE_BYTES),(slot,slot+4),(target,target+1)]
                    if any(a<d and c<b for i,(a,b) in enumerate(spans) for c,d in spans[:i]):continue
                    return (call,pc,pd),{"call":alloc,"cave":ac,"storage":ad,"stub_bytes":an,"ordinal":lead.ordinal,"context":lead.context},[*ar,*pr]
    raise PatchError("No disjoint verified storage for both diagnostic probes")

def summarize(raw,*,tsc_hz=None):
    if len(raw)!=P.CAPACITY*RECORD_BYTES:raise PatchError("Incomplete correlated trace")
    rows=list(struct.iter_unpack("<IIIIIIII",raw))
    # Preserve the original timestamp validator; marker 2 means a changing
    # counter snapshot and therefore cannot be used for correlation.
    if any(r[0]!=1 or r[3] or r[7] for r in rows):raise PatchError("Incomplete or unstable allocation counter snapshot")
    result=P.summarize(b"".join(struct.pack("<IIII",*r[:4]) for r in rows),tsc_hz=tsc_hz)
    snapshots=[r[4:7] for r in rows]
    if any(not 0<=failed<=returned<=entered for entered,returned,failed in snapshots):
        raise PatchError("Inconsistent allocation counters")
    deltas=[tuple(b-a for a,b in zip(old,new)) for old,new in zip(snapshots,snapshots[1:])]
    if any(v<0 for d in deltas for v in d):raise PatchError("Allocation counter reset or wrap")
    ticks=result["interval_ticks"];threshold=2*median(ticks)
    intervals=[{"ticks":t,"allocation_entries":d[0],"allocation_returns":d[1],"null_returns":d[2],"long_interval":t>threshold} for t,d in zip(ticks,deltas)]
    active=[v for v in intervals if any(v[k] for k in ("allocation_entries","allocation_returns","null_returns"))]
    long=[v for v in intervals if v["long_interval"]]
    both=[v for v in active if v["long_interval"]]
    result.update(intervals=intervals,long_interval_threshold_ticks=threshold,
                  allocation_activity_intervals=len(active),long_intervals=len(long),
                  long_intervals_with_allocation_activity=len(both),
                  selected_allocation_entries=sum(d[0] for d in deltas),selected_allocation_returns=sum(d[1] for d in deltas),
                  selected_null_returns=sum(d[2] for d in deltas),
                  interpretation="Selected allocation counter changes near selected presentation intervals only. Non-serializing timestamps, non-atomic snapshots, instrumentation overhead and incomplete allocation coverage apply. No duration, causal attribution or absence of other allocation activity is established.")
    return result

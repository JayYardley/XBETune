"""Bounded read-only sampling of recognized arena cursor usage.

No injection, arbitrary memory addresses, pointer dereference, or writes.
The operator confirms the exact executable is running. Local scan and
remote code comparison identify the selected structural lead, not the
entire running executable or all possible arena writers.
"""
import struct
import time
from datetime import datetime,timezone
from .arena_capacity import scan,usage,MAX_CAPACITY
from .xbdm_reader import DebugError

MAX_SAMPLES=120
DEFAULT_SAMPLES=30

def candidates(x,res):
    arenas,truncated=scan(x,res)
    return sorted((a for a in arenas if a.checked_bumps and not a.ambiguous),
                  key=lambda a:(-a.capacity,a.call)),truncated

def signatures(x,res,arena):
    # The scanner's exact six-instruction initialization and checked bump.
    ins=res.disasm_function(arena.call)
    i=next((i for i,v in enumerate(ins) if v[0]==arena.call),-1)
    if i<1 or i+4>=len(ins):raise DebugError("Missing arena initialization signature")
    spans=[(ins[i-1][0],ins[i+4][0]+ins[i+4][1]-ins[i-1][0])]
    for bump in arena.checked_bumps[:1]:
        ins=res.disasm_function(bump)
        i=next((i for i,v in enumerate(ins) if v[0]==bump),-1)
        if i<0 or i+5>=len(ins):raise DebugError("Missing checked bump signature")
        spans.append((bump,ins[i+5][0]+ins[i+5][1]-bump))
    out=[]
    for va,n in spans:
        raw=x.read_va(va,n)
        if not 1<=n<=64 or not raw or len(raw)!=n:raise DebugError("Invalid arena signature span")
        out.append((va,raw))
    return out

def capture(x,res,monitor,*,rank=1,attempts=DEFAULT_SAMPLES,cancelled=lambda:False,pause=time.sleep):
    if type(rank)!=int or not 1<=rank<=128 or type(attempts)!=int or not 1<=attempts<=MAX_SAMPLES:raise DebugError("Invalid arena sampling settings")
    arenas,truncated=candidates(x,res)
    if rank>len(arenas):raise DebugError("No recognized unambiguous checked arena at this rank")
    a=arenas[rank-1]
    sig=signatures(x,res,a)
    regions=monitor.readable_regions()
    def read(va,n):return monitor.read_probe_bytes(va,n,regions)
    def verify():
        if any(read(va,len(raw))!=raw for va,raw in sig):raise DebugError("Running title does not match arena code signature")
    # Read only the three known static DWORD slots, never the pointer targets.
    # A contiguous triple is read with one request where possible.
    slots=(a.base,a.cursor,a.end)
    lo=min(slots)
    def triple():
        if set(slots)=={lo,lo+4,lo+8}:
            raw=read(lo,12)
            return tuple(struct.unpack_from("<I",raw,v-lo)[0] for v in slots)
        return tuple(struct.unpack("<I",read(v,4))[0] for v in slots)
    values=[];identity=None;skipped=0;attempted=0;resets=0
    for i in range(attempts):
        if cancelled():break
        attempted+=1
        verify()
        first=triple();second=triple()
        if first!=second:
            skipped+=1
        else:
            try:sample=usage(a,*first)
            except ValueError:
                skipped+=1
            else:
                instance=(first[0],first[2])
                if identity is not None and instance!=identity:
                    raise DebugError("Arena backing address changed; begin a new sampling session")
                identity=instance
                used=sample["observed_cursor_bytes"]
                if values and used<values[-1]:resets+=1
                values.append(used)
        if i+1<attempts and not cancelled():pause(1.0)
    verify()
    if not values:raise DebugError("No stable initialized arena samples obtained")
    return {"schema":"xbetune-stage-sample-v1","mode":"arena_usage",
            "patched_sha256":x.sha256(),"utc":datetime.now(timezone.utc).isoformat(),
            "arena_rank":rank,"scan_truncated":truncated,"capacity_bytes":a.capacity,
            "attempted_samples":attempted,"valid_samples":len(values),"skipped_samples":skipped,
            "cursor_decreases":resets,"current_observed_bytes":values[-1],
            "peak_observed_bytes":max(values),"minimum_observed_remaining_bytes":a.capacity-max(values),
            "stopped_early":attempted<attempts,
            "interpretation":"Sampled cursor extent only; gaps between observations can hide higher usage. Not proof of complete ownership, a safe capacity or a continuous peak."}

def capture_file(path,monitor,**kwargs):
    from .xbe import Xbe
    from .analysis import Analyzer
    x=Xbe.load(str(path))
    res=Analyzer(x,symbols=False).run()
    return capture(x,res,monitor,**kwargs)

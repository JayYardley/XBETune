"""One-shot contiguous allocation failure and physical-page availability probe.

Uses the existing documented MmQueryStatistics import (181) only after the
first null return. The original request, return value, GPRs and flags survive.
Requires manual verification of safe kernel-call context and unused storage.
Aggregate post-failure pages do not establish physical free ranges or causality.
"""
import struct
from .runtime_graphics import Code,u32,_rel32,_space
from .allocation_probe import import_at
from .engine_experiments import storage_check
from .paired_memory_probe import nonoverlap
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError

ARGS={165:1,166:5}
SAMPLE_BYTES=52
PAGE=4096
MAX_PAGES=65536

def stats_slot(x):
    slots=[va for va,o in x.kernel_imports.items() if o==181]
    if len(slots)!=1:raise PatchError("Requires exactly one existing MmQueryStatistics import")
    return slots[0]

def blob(cave,slot,stats,storage,ordinal):
    n=ARGS.get(ordinal)
    if n is None:raise PatchError("Requires a contiguous allocator")
    c=Code(cave)
    for _ in range(n):c.emit(b"\xff\x74\x24"+bytes([4*n]))
    c.emit(b"\xff\x15"+u32(slot)+b"\x9c\x60\x85\xc0")
    c.jump(b"\x0f\x85","done")
    # Reserve once (state 0 -> 1). Other failed calls proceed normally.
    c.emit(b"\x31\xc0\xb9\x01\x00\x00\x00\xf0\x0f\xb1\x0d"+u32(storage))
    c.jump(b"\x0f\x85","done")
    for i in range(n):
        c.emit(b"\x8b\x44\x24"+bytes([40+4*i])+b"\xa3"+u32(storage+4+4*i))
    # Allocate a zeroed, 36-byte MM_STATISTICS on the stack.
    c.emit(b"\x83\xec\x24\x31\xc0")
    for off in range(4,36,4):c.emit(b"\x89\x44\x24"+bytes([off]))
    c.emit(b"\xc7\x04\x24"+u32(36)+b"\x54\xff\x15"+u32(stats))
    c.emit(b"\xa3"+u32(storage+24)+b"\x85\xc0")
    c.jump(b"\x0f\x85","publish")
    for src,dst in ((4,28),(8,32),(20,36),(24,40),(28,44),(32,48)):
        c.emit(b"\x8b\x44\x24"+bytes([src])+b"\xa3"+u32(storage+dst))
    c.label("publish")
    c.emit(b"\x83\xc4\x24\xc7\x05"+u32(storage)+u32(2))
    c.label("done")
    c.emit(b"\x61\x9d\xc2"+struct.pack("<H",4*n))
    return c.finish()

def recipes(x,res,call,cave,storage):
    old,slot,ordinal=import_at(x,res,call)
    stats=stats_slot(x)
    if storage%4:raise PatchError("Unaligned failure probe storage")
    payload=blob(cave,slot,stats,storage,ordinal)
    pad=storage_check(x,res,cave,len(payload),exec=True)
    storage_check(x,res,storage,SAMPLE_BYTES,write=True)
    nonoverlap([(call,6),(cave,len(payload)),(storage,SAMPLE_BYTES),(slot,4),(stats,4)],PatchError)
    key=f"allocation-pressure-{call:x}"
    return [Recipe(key+"-code","First failure page statistics wrapper",cave,pad,payload,category="allocation pressure",group=key,depends_on=[key+"-hook"]),
            Recipe(key+"-hook","Redirect verified contiguous allocator",call,old,b"\xe8"+_rel32(call,cave)+b"\x90",category="allocation pressure",group=key,depends_on=[key+"-code"])]

def suggestions(res,limit=12):
    from .engine_discovery import PlacementIndex
    from .allocation_inventory import inventory
    x=res.xbe
    try:stats=stats_slot(x)
    except PatchError:return []
    idx=PlacementIndex(res);out=[]
    leads,limited=inventory(x,res)
    from .allocation_order import scan as ordering
    rows,order_limited=ordering(x,res,leads)
    later={r.later for r in rows} if not limited and not order_limited else set()
    # Preserve surface-specific priority; among equally supported leads,
    # prefer the later request in an observed static sequence.
    from .allocation_inventory import KINDS
    leads=sorted(leads,key=lambda v:(KINDS.index(v.context),v.call not in later,v.call,v.ordinal))
    for lead in leads[:128]:
        if lead.ordinal not in ARGS:continue
        call=lead.call
        try:_,slot,ordinal=import_at(x,res,call)
        except PatchError:continue
        n=len(blob(call,slot,stats,call,ordinal))
        avoid=[(call,call+6),(slot,slot+4),(stats,stats+4)]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            data=idx.find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not data:continue
            try:recipes(x,res,call,cave,data[0])
            except PatchError:continue
            out.append(("allocation_pressure",f"Kernel {ordinal} / first null return + page statistics",call,cave,data[0]));break
        if len(out)>=limit:break
    return out

def validate(x,d):
    call,cave,storage=(d[k] for k in ("call","cave","storage"))
    slot,stats,ordinal=(d.get(k) for k in ("slot","stats_slot","ordinal"))
    if type(slot)!=int or type(stats)!=int or type(ordinal)!=int or ordinal not in ARGS or x.kernel_imports.get(slot)!=ordinal or x.kernel_imports.get(stats)!=181 or stats_slot(x)!=stats:
        raise DebugError("Invalid pressure probe import identities")
    hook=b"\xe8"+_rel32(call,cave)+b"\x90"
    stub=blob(cave,slot,stats,storage,ordinal)
    if x.read_va(call,6)!=hook or x.read_va(cave,len(stub))!=stub or x.read_va(storage,SAMPLE_BYTES)!=bytes(SAMPLE_BYTES):
        raise DebugError("Pressure probe bytes do not match")
    spans=[(call,6),(cave,len(stub)),(storage,SAMPLE_BYTES),(slot,4),(stats,4)]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans[:3]):
        sec=x.section_of_va(va)
        if not sec or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (not sec.executable if i<2 else not sec.writable):raise DebugError("Invalid pressure probe section")
    return hook,stub

def constraint_summary(size,window,alignment):
    """Best-case bound from the privacy-safe span, never a free-range map.

    No starting address is needed to prove a request larger than the
    entire page-rounded window cannot fit. A large enough window is not
    proof of a feasible aligned starting address or contiguous free run.
    """
    required=(size+PAGE-1)//PAGE*PAGE
    if window is None:return {"required_page_bytes":required,"window_upper_bound_bytes":None,"constraint_class":"implicit_bounds_unknown"}
    upper=window//PAGE*PAGE
    if not size:kind="zero_size_request"
    elif not window:kind="empty_or_reversed_window"
    elif alignment and (alignment&(alignment-1) or alignment>0x80000000):kind="non_power_of_two_alignment"
    elif required>upper:kind="request_exceeds_window"
    else:kind="window_not_disproven"
    return {"required_page_bytes":required,"window_upper_bound_bytes":upper,"constraint_class":kind}

def classify(request,available,status):
    if status!=0:return "statistics_unavailable"
    if not request:return "zero_size_request"
    if (request+PAGE-1)//PAGE>available:return "post_failure_aggregate_shortfall"
    return "aggregate_sufficient_cause_unknown"

def summarize(raw,ordinal):
    if len(raw)!=SAMPLE_BYTES or ordinal not in ARGS:raise DebugError("Invalid pressure probe sample")
    state,size,low,high,align,protect,status,total,available,cache,pool,stack,image=struct.unpack("<13I",raw)
    if state==1:raise DebugError("Failure snapshot still being written; capture again")
    if state==0:
        if any(raw):raise DebugError("Invalid unobserved pressure probe")
        return {"failure_observed":False,"interpretation":"No null return recorded at this call site."}
    if state!=2 or (ordinal==165 and any((low,high,align,protect))):raise DebugError("Invalid pressure probe state")
    if status==0 and (not 0<total<=MAX_PAGES or any(p>total for p in (available,cache,pool,stack,image))):
        raise DebugError("Invalid reported physical page counts")
    if status!=0 and any((total,available,cache,pool,stack,image)):raise DebugError("Unexpected statistics after unsuccessful query")
    return {"failure_observed":True,"requested_bytes":size,"statistics_status":status,
            "total_pages":total if status==0 else None,"available_pages":available if status==0 else None,
            "cache_pages":cache if status==0 else None,"pool_pages":pool if status==0 else None,
            "stack_pages":stack if status==0 else None,"image_pages":image if status==0 else None,
            "lowest_physical":low if ordinal==166 else None,"highest_physical":high if ordinal==166 else None,
            "alignment_bytes":align if ordinal==166 else None,"protect":protect if ordinal==166 else None,
            "classification":classify(size,available,status),
            **constraint_summary(size,max(0,high-low+1) if ordinal==166 else None,align if ordinal==166 else None),
            "interpretation":"Physical page counts immediately after first null return, not a pre-call snapshot or a physical free-range map."}

def capture(read,storage,ordinal):
    first=read(storage,SAMPLE_BYTES)
    if first!=read(storage,SAMPLE_BYTES):raise DebugError("Failure snapshot changed during capture")
    return summarize(first,ordinal)

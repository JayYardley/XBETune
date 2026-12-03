"""Experimental high-water observation of one recognized arena cursor writer.

Replays the original MOV [cursor],EAX and observes the value it stored.
No capacity or allocation changes. The operator must verify an initialized,
single-owner arena and unused preloaded storage. Other writers are not covered.
"""
import struct
from dataclasses import replace
from .arena_capacity import scan, MAX_CAPACITY
from .arena_sampler import signatures
from .runtime_graphics import Code,u32,_rel32
from .engine_experiments import storage_check
from .paired_memory_probe import nonoverlap
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError

# lock, sticky fault (contention=1, invalid triple=2, changed base=4,
# saturation=8), observations, peak extent, first backing base (local only).
SAMPLE_BYTES=20
FAULT_MASK=15

def blob(cave,store,storage,base,cursor,end,capacity,writer_counter=None):
    c=Code(cave)
    c.emit(b"\xa3"+u32(cursor)) # replay original MOV without modifying flags
    c.emit(b"\x9c\x60\x89\xc7") # preserve GPRs/flags; EDI = stored cursor
    c.emit(b"\xb8"+u32(1)+b"\x87\x05"+u32(storage)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contended")
    c.emit(b"\x83\x3d"+u32(storage+4)+b"\x00")
    c.jump(b"\x0f\x85","unlock")
    c.emit(b"\x8b\x35"+u32(base)+b"\x85\xf6")
    c.jump(b"\x0f\x84","invalid")
    c.emit(b"\x8b\x15"+u32(end)+b"\x89\xd1\x29\xf1")
    c.jump(b"\x0f\x82","invalid")
    c.emit(b"\x81\xf9"+u32(capacity))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x39\xf7")
    c.jump(b"\x0f\x82","invalid")
    c.emit(b"\x39\xd7")
    c.jump(b"\x0f\x87","invalid")
    c.emit(b"\x3b\x35"+u32(base))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x3b\x15"+u32(end))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x83\x3d"+u32(storage+8)+b"\xff")
    c.jump(b"\x0f\x84","saturated")
    c.emit(b"\x83\x3d"+u32(storage+16)+b"\x00")
    c.jump(b"\x0f\x85","checkbase")
    c.emit(b"\x89\x35"+u32(storage+16))
    c.label("checkbase")
    c.emit(b"\x3b\x35"+u32(storage+16))
    c.jump(b"\x0f\x85","changed")
    c.emit(b"\x29\xf7\x3b\x3d"+u32(storage+12))
    c.jump(b"\x0f\x86","count")
    c.emit(b"\x89\x3d"+u32(storage+12))
    c.label("count")
    if writer_counter is not None:c.emit(b"\xff\x05"+u32(writer_counter))
    c.emit(b"\xff\x05"+u32(storage+8))
    c.jump(b"\xe9","unlock")
    for label,flag in (("invalid",2),("changed",4),("saturated",8)):
        c.label(label)
        c.emit(b"\xf0\x83\x0d"+u32(storage+4)+bytes([flag]))
        c.jump(b"\xe9","unlock")
    c.label("unlock")
    c.emit(b"\xc7\x05"+u32(storage)+u32(0))
    c.jump(b"\xe9","done")
    c.label("contended")
    c.emit(b"\xf0\x83\x0d"+u32(storage+4)+b"\x01")
    c.label("done")
    c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),store+5))
    return c.finish()

def writers(x,res):
    arenas,_=scan(x,res)
    for a in arenas:
        if a.ambiguous:continue
        for bump in a.checked_bumps:
            ins=res.disasm_function(bump)
            i=next((i for i,v in enumerate(ins) if v[0]==bump),-1)
            if i<0 or i+5>=len(ins):continue
            store,n,_,_=ins[i+5]
            if n!=5 or x.read_va(store,5)!=b"\xa3"+u32(a.cursor):continue
            if any(store+j in res.branch_destinations for j in range(5)):continue
            yield store,bump,a

def layout(x,res,store,cave,storage):
    matches=[(b,a) for s,b,a in writers(x,res) if s==store]
    if len(matches)!=1:raise PatchError("Select an unambiguous recognized checked cursor store")
    bump,a=matches[0]
    if storage%4:raise PatchError("Unaligned high-water storage")
    payload=blob(cave,store,storage,a.base,a.cursor,a.end,a.capacity)
    old=x.read_va(store,5)
    pad=storage_check(x,res,cave,len(payload),exec=True)
    storage_check(x,res,storage,SAMPLE_BYTES,write=True)
    nonoverlap([(store,5),(cave,len(payload)),(storage,SAMPLE_BYTES),
                (a.base,4),(a.cursor,4),(a.end,4)],PatchError)
    info={"base":a.base,"cursor":a.cursor,"end":a.end,"capacity":a.capacity,"bump":bump}
    return old,pad,payload,info

def recipes(x,res,store,cave,storage):
    old,pad,payload,_=layout(x,res,store,cave,storage)
    key=f"arena-highwater-{store:x}"
    return [Recipe(key+"-code","Observe selected arena cursor writes",cave,pad,payload,category="arena high-water",group=key,depends_on=[key+"-hook"]),
            Recipe(key+"-hook","Redirect exact checked cursor store",store,old,b"\xe9"+_rel32(store,cave),category="arena high-water",group=key,depends_on=[key+"-code"])]

def suggestions(res,limit=12):
    from .engine_discovery import PlacementIndex
    x=res.xbe;idx=PlacementIndex(res);out=[]
    for store,bump,a in list(writers(x,res))[:128]:
        n=len(blob(store,store,store,a.base,a.cursor,a.end,a.capacity))
        avoid=[(store,store+5)]+[(v,v+4) for v in (a.base,a.cursor,a.end)]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            data=idx.find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not data:continue
            try:layout(x,res,store,cave,data[0])
            except PatchError:continue
            out.append(("arena_highwater",f"{a.capacity:,} byte arena / checked cursor writer",store,cave,data[0]));break
        if len(out)>=limit:break
    return out

def validate(x,d):
    from .xbe import Xbe
    from .analysis import Analyzer
    store,cave,storage=(d[k] for k in ("call","cave","storage"))
    base,cursor,end,capacity,bump=(d.get(k) for k in ("base","cursor","end","capacity","bump"))
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (base,cursor,end,bump)) or type(capacity)!=int or not 0<capacity<=MAX_CAPACITY:
        raise DebugError("Invalid arena identity")
    hook=b"\xe9"+_rel32(store,cave)
    payload=blob(cave,store,storage,base,cursor,end,capacity)
    if x.read_va(store,5)!=hook or x.read_va(cave,len(payload))!=payload or x.read_va(storage,SAMPLE_BYTES)!=bytes(SAMPLE_BYTES):
        raise DebugError("Arena high-water bytes do not match descriptor")
    spans=[(store,5),(cave,len(payload)),(storage,SAMPLE_BYTES),(base,4),(cursor,4),(end,4)]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans):
        sec=x.section_of_va(va)
        if not sec or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (not sec.executable if i<2 else not sec.writable):
            raise DebugError("Invalid arena high-water section")
    # Reconstruct only for local structural verification; never write a file.
    copy=Xbe(bytes(x.data))
    off=copy.va_to_off(store);copy.data[off:off+5]=b"\xa3"+u32(cursor)
    res=Analyzer(copy,symbols=False).run()
    matches=[a for s,b,a in writers(copy,res) if s==store and b==bump and (a.base,a.cursor,a.end,a.capacity)==(base,cursor,end,capacity)]
    if len(matches)!=1:raise DebugError("Arena initialization and checked writer could not be revalidated")
    sig=signatures(copy,res,replace(matches[0],checked_bumps=(bump,)))
    return hook,payload,[(va,raw if va!=bump else raw[:-5]+hook) for va,raw in sig]

def summarize(raw,capacity):
    if len(raw)!=SAMPLE_BYTES:raise DebugError("Invalid high-water sample size")
    lock,fault,count,peak,base=struct.unpack("<5I",raw)
    if lock:raise DebugError("Arena observation busy; capture again")
    if fault&~FAULT_MASK or peak>capacity or (count and not base) or (not count and peak):
        raise DebugError("Invalid high-water counters")
    valid=not fault and count>0
    return {"capacity_bytes":capacity,"observations":count,"fault_flags":fault,
            "peak_observed_bytes":peak if valid else None,
            "minimum_observed_remaining_bytes":capacity-peak if valid else None,
            "interpretation":"Only selected checked cursor writes; other writers, arena resets and missed paths are not covered. Not a safe resize limit."}

def capture(read,storage,capacity):
    first=read(storage,SAMPLE_BYTES)
    if first!=read(storage,SAMPLE_BYTES):raise DebugError("Arena observation changed during capture")
    return summarize(first,capacity)

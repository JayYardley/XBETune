"""All supported checked writers for one arena, sharing a peak and lock.

This covers a bounded set of recognized stores, not all possible writes.
No inferred ownership or capacity edits. Each writer has its own count.
"""
import struct
from dataclasses import replace
from .arena_highwater import blob,writers,summarize as single_summary,SAMPLE_BYTES
from .arena_capacity import MAX_CAPACITY
from .arena_sampler import signatures
from .runtime_graphics import u32,_rel32
from .engine_experiments import storage_check
from .paired_memory_probe import nonoverlap
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError

MAX_WRITERS=8

def groups(x,res):
    found={}
    for store,bump,a in writers(x,res):
        group=found.setdefault(a.call,(a,[]))
        group[1].append((store,bump))
    # Refuse partially supported sets (e.g. a checked bump with a branch
    # into its store), and never silently cap the selected writers.
    return [(a,sorted(set(pairs))) for a,pairs in found.values()
            if 2<=len(set(pairs))<=MAX_WRITERS and
            len({s for s,_ in pairs})==len(set(pairs)) and
            {b for _,b in pairs}==set(a.checked_bumps)]

def payloads(cave,storage,base,cursor,end,capacity,pairs):
    code=bytearray();hooks=[]
    for i,(store,bump) in enumerate(pairs):
        va=cave+len(code)
        code.extend(blob(va,store,storage,base,cursor,end,capacity,storage+SAMPLE_BYTES+i*4))
        hooks.append((store,b"\xe9"+_rel32(store,va)))
    return bytes(code),hooks

def size(n):
    return SAMPLE_BYTES+4*n

def placement(x,res,a,pairs,cave,storage):
    if storage%4 or cave%4:raise PatchError("Arena diagnostic storage must be aligned")
    code,hooks=payloads(cave,storage,a.base,a.cursor,a.end,a.capacity,pairs)
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,storage,size(len(pairs)),write=True)
    spans=[(cave,len(code)),(storage,size(len(pairs)))]+[(v,4) for v in (a.base,a.cursor,a.end)]+[(s,5) for s,_ in pairs]
    nonoverlap(spans,PatchError)
    for va,n in spans:
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):
            raise PatchError("Requires file-backed preloaded arena probe spans")
    return code,hooks,pad

def layout(x,res,store,cave,storage):
    matches=[(a,p) for a,p in groups(x,res) if p[0][0]==store]
    if len(matches)!=1:raise PatchError("Choose the first store of a supported multi-writer arena")
    a,pairs=matches[0]
    code,hooks,pad=placement(x,res,a,pairs,cave,storage)
    info={"base":a.base,"cursor":a.cursor,"end":a.end,"capacity":a.capacity,
          "writers":[list(p) for p in pairs],"padding":pad[0]}
    return code,hooks,pad,info

def recipes(x,res,store,cave,storage):
    code,hooks,pad,_=layout(x,res,store,cave,storage)
    key=f"arena-multi-{store:x}"
    parts=[("code",cave,pad,code)]+[(f"writer-{i}",va,x.read_va(va,5),hook) for i,(va,hook) in enumerate(hooks)]
    return [Recipe(key+"-"+name,"Coordinated arena observation "+name,va,old,new,
                   category="arena high-water",group=key,
                   depends_on=[key+"-"+other for other,*_ in parts if other!=name])
            for name,va,old,new in parts]

def suggestions(res,limit=12):
    from .engine_discovery import PlacementIndex
    x=res.xbe;idx=PlacementIndex(res);out=[]
    for a,pairs in groups(x,res)[:128]:
        first=pairs[0][0]
        n=len(payloads(first,first,a.base,a.cursor,a.end,a.capacity,pairs)[0])
        avoid=[(s,s+5) for s,_ in pairs]+[(v,v+4) for v in (a.base,a.cursor,a.end)]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            data=idx.find(size(len(pairs)),writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not data:continue
            try:placement(x,res,a,pairs,cave,data[0])
            except PatchError:continue
            out.append(("arena_multi",f"{a.capacity:,} byte arena / {len(pairs)} checked writers",first,cave,data[0]));break
        if len(out)>=limit:break
    return out

def validate(x,d):
    from .xbe import Xbe
    from .analysis import Analyzer
    def address(v):return type(v)==int and 0x10000<=v<0x80000000
    store,cave,storage,base,cursor,end=(d.get(k) for k in ("call","cave","storage","base","cursor","end"))
    cap=d.get("capacity");padding=d.get("padding");raw=d.get("writers")
    if not all(address(v) for v in (store,cave,storage,base,cursor,end)) or cave%4 or storage%4 or type(cap)!=int or not 0<cap<=MAX_CAPACITY or type(padding)!=int or padding not in (0,0x90,0xcc):
        raise DebugError("Invalid multi-writer arena identity")
    if not isinstance(raw,list) or not 2<=len(raw)<=MAX_WRITERS or any(not isinstance(p,list) or len(p)!=2 or not all(address(v) for v in p) for p in raw):
        raise DebugError("Invalid writer identities")
    pairs=[tuple(p) for p in raw]
    if pairs!=sorted(set(pairs)) or len({s for s,_ in pairs})!=len(pairs) or pairs[0][0]!=store:
        raise DebugError("Invalid writer order or duplicate identity")
    code,hooks=payloads(cave,storage,base,cursor,end,cap,pairs)
    spans=[(cave,len(code)),(storage,size(len(pairs)))]+[(v,4) for v in (base,cursor,end)]+[(s,5) for s,_ in pairs]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (not sec.executable if i==0 or i>=5 else not sec.writable):
            raise DebugError("Invalid multi-writer arena section")
    if x.read_va(cave,len(code))!=code or x.read_va(storage,size(len(pairs)))!=bytes(size(len(pairs))) or any(x.read_va(va,5)!=hook for va,hook in hooks):
        raise DebugError("Multi-writer arena code does not match descriptor")
    # Remove the diagnostic code for the structural rescan, as it is not
    # part of the source's original function discovery.
    copy=Xbe(bytes(x.data))
    off=copy.va_to_off(cave);copy.data[off:off+len(code)]=bytes([padding])*len(code)
    for va,_ in hooks:
        off=copy.va_to_off(va);copy.data[off:off+5]=b"\xa3"+u32(cursor)
    res=Analyzer(copy,symbols=False).run()
    matches=[a for a,p in groups(copy,res) if p==pairs and (a.base,a.cursor,a.end,a.capacity)==(base,cursor,end,cap)]
    if len(matches)!=1:raise DebugError("Multi-writer arena structure could not be revalidated")
    a=matches[0];sig={}
    for _,bump in pairs:
        for va,original in signatures(copy,res,replace(a,checked_bumps=(bump,))):
            sig[va]=x.read_va(va,len(original))
    return hooks[0][1],code,sorted(sig.items())

def summarize(raw,capacity,n):
    if not 2<=n<=MAX_WRITERS or len(raw)!=size(n):raise DebugError("Invalid multi-writer sample length")
    s=single_summary(raw[:SAMPLE_BYTES],capacity)
    counts=list(struct.unpack_from("<"+"I"*n,raw,SAMPLE_BYTES))
    if sum(counts)!=s["observations"]:raise DebugError("Inconsistent per-writer counts")
    s.update({"writer_count":n,"writer_observations":counts,
              "observed_writers":sum(v>0 for v in counts),
              "interpretation":"Shared peak across the selected checked stores only. Unobserved writers and unknown paths remain coverage gaps; no safe resize limit."})
    return s

def capture(read,storage,capacity,n):
    first=read(storage,size(n))
    if first!=read(storage,size(n)):raise DebugError("Arena observations changed during capture")
    return summarize(first,capacity,n)

"""Paired call-site counters. Counts are not live allocation counts.

The allocator wrapper preserves the existing argument/return ABI; the release
wrapper increments a counter then tail-jumps through the original kernel thunk.
No pointer addresses are stored and no allocator parameters are modified.
"""
import struct
from .allocation_probe import blob as allocation_blob,import_at
from .allocation_lifetime import inventory,ALLOC
from .runtime_graphics import u32,_rel32,_space
from .engine_experiments import storage_check
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError

SAMPLE_BYTES=20
def release_blob(slot,storage):
    # PUSHFD / LOCK INC [counter] / POPFD / JMP [original import].
    return b"\x9c\xf0\xff\x05"+u32(storage)+b"\x9d\xff\x25"+u32(slot)

def pair_for(xbe,res,call):
    _,pairs,_=inventory(xbe,res)
    matches=[p for p in pairs if p.allocation==call]
    if len(matches)!=1:raise PatchError("Select an allocation with one supported static release relationship")
    return matches[0]

def layout(xbe,res,call,cave,storage,*,pair=None,trace=False):
    pair=pair if pair is not None else pair_for(xbe,res,call)
    if pair.allocation!=call:raise PatchError("Pair does not match allocation")
    old,slot,ordinal=import_at(xbe,res,call)
    if pair.ordinal!=ordinal:raise PatchError("Allocation identity mismatch")
    release=pair.release;free=_space(xbe,release,6,executable=True)
    if free[:2]!=b"\xff\x15" or any(release<v<release+6 for v in res.branch_destinations):
        raise PatchError("Unsupported release call")
    free_slot=struct.unpack_from("<I",free,2)[0]
    if xbe.kernel_imports.get(free_slot)!=ALLOC[ordinal]:raise PatchError("Release family mismatch")
    a,b=probe_blobs(cave,slot,free_slot,storage,ordinal,trace)
    payload=a+b
    return old,free,payload,len(a),{"release":release,"release_slot":free_slot,"slot":slot,"ordinal":ordinal}

def probe_blobs(cave,slot,free_slot,storage,ordinal,trace=False):
    if trace=="ledger":
        from .memory_ledger import blobs
        return blobs(cave,slot,free_slot,storage,ordinal)
    if trace:
        from .memory_event_trace import blobs
        return blobs(cave,slot,free_slot,storage,ordinal)
    return allocation_blob(cave,slot,storage,ordinal),release_blob(free_slot,storage+16)

def storage_size(trace=False):
    if trace=="ledger":
        from .memory_ledger import SAMPLE_BYTES as ledger_bytes
        return ledger_bytes
    if trace:
        from .memory_event_trace import SAMPLE_BYTES as trace_bytes
        return trace_bytes
    return SAMPLE_BYTES

def nonoverlap(spans,exc):
    for i,(a,n) in enumerate(spans):
        if any(a<b+m and b<a+n for b,m in spans[i+1:]):raise exc("Overlapping paired probe spans")

def recipes(xbe,res,call,cave,storage,*,pair=None,trace=False):
    if storage%4:raise PatchError("Unaligned paired counter storage")
    old,free,payload,offset,d=layout(xbe,res,call,cave,storage,pair=pair,trace=trace)
    n=storage_size(trace)
    padding=storage_check(xbe,res,cave,len(payload),exec=True)
    storage_check(xbe,res,storage,n,write=True)
    nonoverlap([(call,6),(d["release"],6),(cave,len(payload)),(storage,n),(d["slot"],4),(d["release_slot"],4)],PatchError)
    key=f"paired-memory-{call:x}"
    parts=[("code",cave,padding,payload),("alloc",call,old,b"\xe8"+_rel32(call,cave)+b"\x90"),("free",d["release"],free,b"\xe8"+_rel32(d["release"],cave+offset)+b"\x90")]
    return [Recipe(key+"-"+name,"Paired memory observation "+name,va,before,after,category="paired memory probe",group=key,depends_on=[key+"-"+other for other,_,_,_ in parts if other!=name]) for name,va,before,after in parts]

def suggestions(res,limit=12,*,trace=False):
    from .engine_discovery import PlacementIndex
    x=res.xbe;idx=PlacementIndex(res);out=[]
    _,pairs,_=inventory(x,res)
    # Prefer contiguous surfaces first, then pool call-site pairs.
    for pair in sorted(pairs,key=lambda p:(p.ordinal not in (165,166),p.allocation,p.release))[:128]:
        call=pair.allocation
        try:
            _,slot,ordinal=import_at(x,res,call)
            n=sum(map(len,probe_blobs(call,slot,slot,call,ordinal,trace)))
        except PatchError:continue
        avoid=[(call,call+6),(pair.release,pair.release+6)]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            data=idx.find(storage_size(trace),writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not data:continue
            try:recipes(x,res,call,cave,data[0],pair=pair,trace=trace)
            except PatchError:continue
            out.append(("memory_ledger" if trace=="ledger" else "memory_trace" if trace else "memory_pair",f"Kernel {ordinal} → {ALLOC[ordinal]}",call,cave,data[0]));break
        if len(out)>=limit:break
    return out

def validate(x,d):
    from .allocation_probe import ORDINAL_ARGS
    call,cave,storage=(d[k] for k in ("call","cave","storage"))
    release,slot,free_slot,ordinal=(d.get(k) for k in ("release","slot","release_slot","ordinal"))
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (release,slot,free_slot)) or type(ordinal)!=int or ordinal not in ORDINAL_ARGS or x.kernel_imports.get(slot)!=ordinal or x.kernel_imports.get(free_slot)!=ALLOC[ordinal]:
        raise DebugError("Invalid paired import identities")
    trace="ledger" if d.get("mode")=="memory_ledger" else d.get("mode")=="memory_trace"
    a,b=probe_blobs(cave,slot,free_slot,storage,ordinal,trace)
    payload=a+b
    n=storage_size(trace)
    hook=b"\xe8"+_rel32(call,cave)+b"\x90"
    free=b"\xe8"+_rel32(release,cave+len(a))+b"\x90"
    if x.read_va(call,6)!=hook or x.read_va(release,6)!=free or x.read_va(cave,len(payload))!=payload or x.read_va(storage,n)!=bytes(n):
        raise DebugError("Paired probe bytes do not match descriptor")
    spans=[(call,6),(release,6),(cave,len(payload)),(storage,n),(slot,4),(free_slot,4)]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans[:4]):
        sec=x.section_of_va(va)
        if not sec or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (not sec.executable if i<3 else not sec.writable):
            raise DebugError("Invalid paired probe section")
    return hook,payload,free

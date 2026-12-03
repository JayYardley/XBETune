"""Observe successful results of an existing MmQueryStatistics call.

Recognizes only a 36-byte static writable output structure with exact
Length initialization and PUSH immediate. No additional kernel calls,
no arbitrary pointer following. Requires confirmed single-owner context.
Latest observation is not necessarily current free memory at capture time.
"""
import struct
from .runtime_graphics import Code,u32,_rel32
from .engine_experiments import storage_check
from .paired_memory_probe import nonoverlap
from .arena_capacity import adjacent
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError

SAMPLE_BYTES=24
MAX_PAGES=65536
FAULT_MASK=7
# lock, faults (contention, invalid stats, saturation), successful samples,
# latest total, latest available, minimum observed available.

def identity(x,res,call):
    ins=res.disasm_function(call)
    i=next((i for i,v in enumerate(ins) if v[0]==call),-1)
    if i<2:raise PatchError("No exact static statistics initialization")
    seq=ins[i-2:i+1]
    if not adjacent(seq,res.branch_destinations,allow_first=True) or [v[2] for v in seq]!=["mov","push","call"]:
        raise PatchError("Statistics call is not an uninterrupted exact sequence")
    init,push,old=(x.read_va(v[0],v[1]) for v in seq)
    if not old or len(old)!=6 or old[:2]!=b"\xff\x15" or not push or len(push)!=5 or push[0]!=0x68:
        raise PatchError("Unsupported statistics call or output pointer")
    slot=struct.unpack_from("<I",old,2)[0];buf=struct.unpack_from("<I",push,1)[0]
    if x.kernel_imports.get(slot)!=181 or init!=b"\xc7\x05"+u32(buf)+u32(36):
        raise PatchError("Expected exact MmQueryStatistics import and 36-byte Length")
    sec=x.section_of_va(buf)
    if buf%4 or not sec or not sec.writable or not sec.flags&2 or buf+36>sec.vaddr+min(sec.vsize,sec.raw_size):
        raise PatchError("Statistics buffer is not a preloaded writable static structure")
    nonoverlap([(seq[0][0],21),(buf,36),(slot,4)],PatchError)
    return old,slot,buf,seq[0][0]

def blob(cave,slot,buf,storage):
    c=Code(cave)
    # Original stdcall argument and return preserved. Reserve the diagnostic
    # lock only after original query returns; never serialize the game call.
    c.emit(b"\xff\x74\x24\x04\xff\x15"+u32(slot)+b"\x9c\x60\x85\xc0")
    c.jump(b"\x0f\x85","done")
    c.emit(b"\xb8"+u32(1)+b"\x87\x05"+u32(storage)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contended")
    c.emit(b"\x83\x3d"+u32(storage+4)+b"\x00")
    c.jump(b"\x0f\x85","unlock")
    c.emit(b"\x81\x7c\x24\x28"+u32(buf))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x83\x3d"+u32(buf)+b"\x24")
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x8b\x15"+u32(buf+4)+b"\x85\xd2")
    c.jump(b"\x0f\x84","invalid")
    c.emit(b"\x81\xfa"+u32(MAX_PAGES))
    c.jump(b"\x0f\x87","invalid")
    c.emit(b"\x8b\x0d"+u32(buf+8)+b"\x39\xd1")
    c.jump(b"\x0f\x87","invalid")
    c.emit(b"\x3b\x15"+u32(buf+4))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x3b\x0d"+u32(buf+8))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x83\x3d"+u32(storage+8)+b"\xff")
    c.jump(b"\x0f\x84","saturated")
    c.emit(b"\x83\x3d"+u32(storage+8)+b"\x00")
    c.jump(b"\x0f\x84","first")
    c.emit(b"\x3b\x15"+u32(storage+12))
    c.jump(b"\x0f\x85","invalid")
    c.emit(b"\x3b\x0d"+u32(storage+20))
    c.jump(b"\x0f\x83","publish")
    c.label("first")
    c.emit(b"\x89\x0d"+u32(storage+20))
    c.label("publish")
    c.emit(b"\x89\x15"+u32(storage+12)+b"\x89\x0d"+u32(storage+16)+b"\xff\x05"+u32(storage+8))
    c.jump(b"\xe9","unlock")
    for label,flag in (("invalid",2),("saturated",4)):
        c.label(label);c.emit(b"\xf0\x83\x0d"+u32(storage+4)+bytes([flag]))
        c.jump(b"\xe9","unlock")
    c.label("unlock")
    c.emit(b"\xc7\x05"+u32(storage)+u32(0))
    c.jump(b"\xe9","done")
    c.label("contended")
    c.emit(b"\xf0\x83\x0d"+u32(storage+4)+b"\x01")
    c.label("done")
    c.emit(b"\x61\x9d\xc2\x04\x00")
    return c.finish()

def layout(x,res,call,cave,storage):
    old,slot,buf,start=identity(x,res,call)
    if storage%4:raise PatchError("Unaligned statistics counter")
    code=blob(cave,slot,buf,storage)
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,storage,SAMPLE_BYTES,write=True)
    spans=[(start,21),(cave,len(code)),(storage,SAMPLE_BYTES),(slot,4),(buf,36)]
    nonoverlap(spans,PatchError)
    for va,n in spans:
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):raise PatchError("Requires preloaded file-backed spans")
    return old,pad,code,{"slot":slot,"buffer":buf,"padding":pad[0]}

def recipes(x,res,call,cave,storage):
    old,pad,code,_=layout(x,res,call,cave,storage)
    key=f"physical-pages-{call:x}"
    return [Recipe(key+"-code","Observe existing physical page statistics",cave,pad,code,category="physical page observation",group=key,depends_on=[key+"-hook"]),
            Recipe(key+"-hook","Redirect exact statistics call",call,old,b"\xe8"+_rel32(call,cave)+b"\x90",category="physical page observation",group=key,depends_on=[key+"-code"])]

def suggestions(res,limit=12):
    from .engine_discovery import PlacementIndex
    x=res.xbe;idx=PlacementIndex(res);out=[]
    calls=sorted({va for f in res.funcs.values() for va,o,_ in f.kernel_calls if o==181})
    for call in calls[:128]:
        try:_,slot,buf,start=identity(x,res,call)
        except PatchError:continue
        n=len(blob(call,slot,buf,call))
        avoid=[(start,start+21),(buf,buf+36),(slot,slot+4)]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            data=idx.find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=1)
            if not data:continue
            try:layout(x,res,call,cave,data[0])
            except PatchError:continue
            out.append(("physical_pages","Existing kernel statistics call",call,cave,data[0]));break
        if len(out)>=limit:break
    return out

def validate(x,d):
    from .xbe import Xbe
    from .analysis import Analyzer
    call,cave,storage=(d[k] for k in ("call","cave","storage"))
    slot,buf,padding=(d.get(k) for k in ("slot","buffer","padding"))
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (slot,buf)) or x.kernel_imports.get(slot)!=181 or type(padding)!=int or padding not in (0,0x90,0xcc):
        raise DebugError("Invalid physical statistics identity")
    hook=b"\xe8"+_rel32(call,cave)+b"\x90"
    code=blob(cave,slot,buf,storage)
    if x.read_va(call,6)!=hook or x.read_va(cave,len(code))!=code or x.read_va(storage,SAMPLE_BYTES)!=bytes(SAMPLE_BYTES):
        raise DebugError("Physical statistics probe bytes mismatch")
    spans=[(call-15,21),(cave,len(code)),(storage,SAMPLE_BYTES),(slot,4),(buf,36)]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or (i<2 and not sec.executable) or (i in (2,4) and not sec.writable):
            raise DebugError("Invalid physical statistics probe section")
    copy=Xbe(bytes(x.data))
    off=copy.va_to_off(call);copy.data[off:off+6]=b"\xff\x15"+u32(slot)
    off=copy.va_to_off(cave);copy.data[off:off+len(code)]=bytes([padding])*len(code)
    res=Analyzer(copy,symbols=False).run()
    try:_,_,_,info=layout(copy,res,call,cave,storage)
    except PatchError as e:raise DebugError("Physical statistics structure no longer validates") from e
    if any(info[k]!=d.get(k) for k in info):raise DebugError("Physical statistics descriptor identity mismatch")
    return hook,code

def summarize(raw):
    if len(raw)!=SAMPLE_BYTES:raise DebugError("Invalid physical statistics sample")
    lock,fault,n,total,available,minimum=struct.unpack("<6I",raw)
    if lock:raise DebugError("Statistics observation busy; capture again")
    if fault&~FAULT_MASK or (n and not 0<=minimum<=available<=total<=MAX_PAGES) or (n and not total) or (not n and any((total,available,minimum))):
        raise DebugError("Invalid physical statistics counters")
    valid=n>0 and not fault
    return {"successful_queries":n,"fault_flags":fault,"total_pages":total if valid else None,
            "available_pages":available if valid else None,"minimum_observed_available_pages":minimum if valid else None,
            "interpretation":"Latest successful existing kernel query, not necessarily current memory at capture. No contiguous-range information."}

def capture(read,storage):
    first=read(storage,SAMPLE_BYTES)
    if first!=read(storage,SAMPLE_BYTES):raise DebugError("Statistics changed during capture")
    return summarize(first)

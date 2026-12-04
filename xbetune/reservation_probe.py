"""Scoped guarded-reservation observations. Counters contain no pointers.
Atomic increments preserve flags. Stable captures can still describe an
in-flight invocation; independent counters are not a per-thread trace.
"""
import struct
from .runtime_graphics import u32,_rel32
from .xbdm_reader import DebugError
from .heap_inventory import _writable
from .disasm import disasm

MODE="reservation_outcome"
KEYS=("entered","early_success","early_null","reserved_a_success","reserved_a_null",
      "fallback_a_success","fallback_a_null","fallback_b_success","fallback_b_null",
      "completed_reserved","completed_fallback")
RECOVERY_KEYS=("release_attempted","release_returned")
SAMPLE_BYTES=4*len(KEYS)
MAX_COUNT=1000000

def sample_bytes(recovery=False):return 4*(len(KEYS)+(len(RECOVERY_KEYS) if recovery else 0))

def inc(c,storage,key):
    if storage is not None:
        c.emit(b"\x9c\xf0\xff\x05"+u32(storage+4*(KEYS+RECOVERY_KEYS).index(key))+b"\x9d")

def result_count(c,storage,prefix):
    if storage is None:return
    # Preserve allocator result registers and EFLAGS on either branch.
    c.emit(b"\x9c\x85\xc0")
    c.jump(b"\x0f\x84",prefix+"_null")
    inc(c,storage,prefix+"_success")
    c.jump(b"\xe9",prefix+"_done")
    c.label(prefix+"_null");inc(c,storage,prefix+"_null")
    c.label(prefix+"_done");c.emit(b"\x9d")

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!=MODE:return None
    recovery=any(k in v for k in RECOVERY_KEYS)
    keys=KEYS+RECOVERY_KEYS if recovery else KEYS
    if any(type(v.get(k))!=int or not 0<=v[k]<=MAX_COUNT for k in keys):return None
    n={k:v[k] for k in keys}
    ra=n["reserved_a_success"]+n["reserved_a_null"]
    fa=n["fallback_a_success"]+n["fallback_a_null"]
    fb=n["fallback_b_success"]+n["fallback_b_null"]
    if recovery and not 0<=n["release_returned"]<=n["release_attempted"]<=n["reserved_a_null"]:return None
    fallback_limit=n["early_null"]+n.get("release_returned",0)
    reserved_limit=n["reserved_a_success"] if recovery else ra
    if not (n["early_success"]+n["early_null"]<=n["entered"] and n["completed_reserved"]<=reserved_limit and ra<=n["early_success"] and n["completed_fallback"]<=fb<=fa<=fallback_limit):return None
    complete=n["entered"]>0 and n["completed_reserved"]+n["completed_fallback"]==n["entered"]
    if not n["entered"]:classification="not_reached"
    elif not complete:classification="incomplete"
    else:
        kinds=[]
        if n["reserved_a_success"]:kinds.append("reserved_both")
        if n["reserved_a_null"] and not recovery:kinds.append("failure_shifted_to_earlier")
        if n["completed_fallback"]:
            failed=bool(n["fallback_a_null"] or n["fallback_b_null"])
            if recovery and n["release_returned"]:
                if n["early_null"]:kinds.append("mixed_recovery_fallback")
                else:kinds.append("recovery_fallback_failed" if failed else "recovery_both")
            else:kinds.append("fallback_allocation_failed" if failed else "fallback_both")
        classification=kinds[0] if len(kinds)==1 else "mixed_outcomes"
    result={"mode":MODE,**n,"complete":complete,"classification":classification}
    if any(k in v and v[k]!=result[k] for k in ("complete","classification")):return None
    return result

def capture(read,storage,*,recovery=False):
    keys=KEYS+RECOVERY_KEYS if recovery else KEYS
    size=sample_bytes(recovery)
    raw=read(storage,size)
    if len(raw)!=size or raw!=read(storage,size):raise DebugError("Reservation counters changed during capture")
    result=clean({"mode":MODE,**dict(zip(keys,struct.unpack("<"+"I"*len(keys),raw)))})
    if result is None:raise DebugError("Invalid or inconsistent reservation counters")
    return result

def description(s):
    return ("Early reservation success: "+str(s["early_success"])+"; early null/fallback: "+str(s["early_null"])
            +"; earlier allocation null after reservation: "+str(s["reserved_a_null"])
            +"; fallback earlier/later null: "+str(s["fallback_a_null"])+"/"+str(s["fallback_b_null"])
            +"; completed invocations: "+str(s["completed_reserved"]+s["completed_fallback"])+"/"+str(s["entered"])
            +("; unpublished reservation release calls/returns: "+str(s["release_attempted"])+"/"+str(s["release_returned"]) if "release_attempted" in s else "")
            +". "+s["classification"].replace("_"," ")+". Selected call counts only; release return does not prove physical reclamation.")

def _block(x,raw,ordinal):
    n={165:1,166:5}.get(ordinal)
    ins=disasm(raw,0x10000)
    if n is None or len(ins)!=n+2 or sum(v[1] for v in ins)!=len(raw):raise DebugError("Invalid original reservation block")
    for va,size,m,_ in ins[:n]:
        part=raw[va-0x10000:va-0x10000+size]
        if m!="push" or not (size==5 and part[0]==0x68 or size==2 and part[0]==0x6a):raise DebugError("Invalid reservation arguments")
    if raw[-11:-9]!=b"\xff\x15" or raw[-5:-4]!=b"\xa3":raise DebugError("Invalid original allocator/store")
    thunk=struct.unpack_from("<I",raw,len(raw)-9)[0];slot=struct.unpack_from("<I",raw,len(raw)-4)[0]
    if x.kernel_imports.get(thunk)!=ordinal or not _writable(x,slot):raise DebugError("Invalid reservation allocation identity")
    return thunk,slot

def validate(x,d):
    from .allocation_reorder import guarded_blob
    call,cave,storage=(d.get(k) for k in ("call","cave","storage"));ordinal=d.get("ordinal")
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (call,cave,storage)) or storage%4 or ordinal not in (165,166):raise DebugError("Invalid reservation probe addresses")
    try:
        a,b,gap=(bytes.fromhex(d[k]) for k in ("first_block","later_block","gap"))
    except (ValueError,TypeError,KeyError):raise DebugError("Invalid reservation probe blocks")
    if not 0<len(a)+len(b)+len(gap)<=64 or len(gap)>20 or gap and ordinal!=165:raise DebugError("Invalid reservation block extent")
    ta,sa=_block(x,a,ordinal);tb,sb=_block(x,b,ordinal)
    if ta!=tb or sa==sb:raise DebugError("Invalid paired result slots")
    targets=[]
    for va,n,m,_ in disasm(gap,0x10000):
        raw=gap[va-0x10000:va-0x10000+n]
        if raw==b"\x90":continue
        if n!=10 or raw[:2]!=b"\xc7\x05":raise DebugError("Invalid reservation initialization gap")
        slot=struct.unpack_from("<I",raw,2)[0]
        if slot in (sa,sb) or slot in targets or not _writable(x,slot):raise DebugError("Invalid reservation initialization slot")
        targets.append(slot)
    if gap and (not targets or sum(v[1] for v in disasm(gap,0x10000))!=len(gap)):raise DebugError("Incomplete initialization gap")
    release=d.get("release_slot")
    recovery="release_slot" in d
    if recovery:
        if type(release)!=int or release%4 or [v for v,o in x.kernel_imports.items() if o==171]!=[release]:raise DebugError("Invalid unique contiguous release import")
        sec=x.section_of_va(release)
        if not sec or not sec.flags&2 or x.read_va(release,4) is None:raise DebugError("Invalid release import section")
    end=call+len(a)+len(b)+len(gap);stub=guarded_blob(cave,end,a,b,gap,storage=storage,release_slot=release)
    hook=b"\xe9"+_rel32(call,cave)+b"\x90"*(end-call-5)
    spans=[(call,len(hook)),(cave,len(stub)),(storage,sample_bytes(recovery)),(ta,4),(sa,4),(sb,4)]+[(v,4) for v in targets]+([(release,4)] if recovery else [])
    for i,(v,n) in enumerate(spans):
        if any(v<w+k and w<v+n for w,k in spans[i+1:]):raise DebugError("Overlapping reservation probe ranges")
        sec=x.section_of_va(v)
        if not sec or v+n>sec.vaddr+min(sec.vsize,sec.raw_size):raise DebugError("Invalid reservation section")
        if i<3 and (not sec.flags&2 or (not sec.executable if i<2 else not sec.writable or sec.executable)):raise DebugError("Invalid reservation probe permissions")
    if x.read_va(call,len(hook))!=hook or x.read_va(cave,len(stub))!=stub or x.read_va(storage,sample_bytes(recovery))!=bytes(sample_bytes(recovery)):raise DebugError("Reservation probe bytes differ")
    return hook,stub

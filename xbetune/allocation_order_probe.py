"""Bounded two-site entry/return observation trace, not a lifetime ledger.

No added kernel calls, allocation changes, pointer storage or cross-call
locks. Record reservation order is not exact kernel execution order;
overflow and concurrent in-flight requests limit interpretation.
"""
import struct
from .runtime_graphics import Code,u32,_rel32
from .allocation_probe import import_at
from .allocation_order import scan
from .engine_experiments import storage_check
from .paired_memory_probe import nonoverlap
from .patch import Recipe,PatchError
from .xbdm_reader import DebugError

CAPACITY=32
HEADER=8
RECORD=16
SAMPLE_BYTES=HEADER+CAPACITY*RECORD
MODE="allocation_order_trace"

def blob(cave,slot,storage,ordinal,role,*,track_release=False):
    if ordinal not in (165,166) or role not in (1,2):raise PatchError("Unsupported allocation trace ABI")
    n=1 if ordinal==165 else 5
    c=Code(cave)
    def log(kind):
        label=str(kind)
        c.emit(b"\x9c\x60")
        c.label("retry"+label)
        c.emit(b"\xa1"+u32(storage)+b"\x83\xf8"+bytes([CAPACITY]))
        c.jump(b"\x0f\x83","full"+label)
        c.emit(b"\x8d\x48\x01\xf0\x0f\xb1\x0d"+u32(storage))
        c.jump(b"\x0f\x85","retry"+label)
        c.emit(b"\xc1\xe0\x04\x05"+u32(storage+HEADER))
        # Original first argument at ESP+40 after PUSHFD/PUSHAD.
        c.emit(b"\x8b\x54\x24\x28\x89\x50\x04")
        if kind==2:
            # Save only a boolean null-return indicator, never a pointer.
            c.emit(b"\x31\xd2\x83\x7c\x24\x1c\x00\x0f\x94\xc2\x89\x50\x08")
        if track_release and role==1 and kind==2:
            c.emit(b"\x8b\x54\x24\x1c\x89\x50\x0c")
        c.emit(b"\xc7\x00"+u32((role-1)*2+kind))
        c.jump(b"\xe9","done"+label)
        c.label("full"+label);c.emit(b"\xc7\x05"+u32(storage+4)+u32(1))
        c.label("done"+label);c.emit(b"\x61\x9d")
    log(1)
    for _ in range(n):c.emit(b"\xff\x74\x24"+bytes([4*n]))
    c.emit(b"\xff\x15"+u32(slot))
    log(2)
    c.emit(b"\xc2"+struct.pack("<H",4*n))
    return c.finish()

def release_blob(cave,slot,storage):
    """Record a completed release at the same sequence reservation point."""
    c=Code(cave)
    c.emit(b"\xff\x74\x24\x04\xff\x15"+u32(slot)+b"\x9c\x60")
    c.label("retry")
    c.emit(b"\xa1"+u32(storage)+b"\x83\xf8"+bytes([CAPACITY]))
    c.jump(b"\x0f\x83","full")
    c.emit(b"\x8d\x48\x01\xf0\x0f\xb1\x0d"+u32(storage))
    c.jump(b"\x0f\x85","retry")
    c.emit(b"\xc1\xe0\x04\x05"+u32(storage+HEADER)+b"\x8b\x54\x24\x28\x89\x50\x0c\xc7\x00"+u32(5))
    c.jump(b"\xe9","done")
    c.label("full");c.emit(b"\xc7\x05"+u32(storage+4)+u32(1))
    c.label("done");c.emit(b"\x61\x9d\xc2\x04\x00")
    return c.finish()

def release_identity(x,res,call,ordinal):
    from .paired_memory_probe import pair_for
    from .allocation_lifetime import exact_call,ALLOC
    pair=pair_for(x,res,call)
    if pair.ordinal!=ordinal:raise PatchError("Release family changed")
    release=pair.release
    if any(release<v<release+6 for v in res.branch_destinations) or not any(row[0]==release and exact_call(x,row,ALLOC[ordinal]) for row in res.disasm_function(release)):raise PatchError("Unsupported release hook")
    old=x.read_va(release,6)
    if not old or old[:2]!=b"\xff\x15":raise PatchError("Invalid release call")
    slot=struct.unpack_from("<I",old,2)[0]
    return release,slot,old

def build(x,res,call,later,cave,storage,*,track_release=False):
    if storage%4 or call>=later:raise PatchError("Invalid paired allocation placement")
    a,slot,o=import_at(x,res,call);b,slot2,o2=import_at(x,res,later)
    first=blob(cave,slot,storage,o,1,track_release=track_release)
    second=blob(cave+len(first),slot2,storage,o2,2)
    payload=first+second
    extra={};release_part=None;release_spans=[];slots={slot,slot2}
    if track_release:
        release,free_slot,old=release_identity(x,res,call,o)
        release_part=("release",release,old,b"\xe8"+_rel32(release,cave+len(payload))+b"\x90")
        payload+=release_blob(cave+len(payload),free_slot,storage)
        extra={"release":release,"release_slot":free_slot};release_spans=[(release,6)];slots.add(free_slot)
    pad=storage_check(x,res,cave,len(payload),exec=True)
    storage_check(x,res,storage,SAMPLE_BYTES,write=True)
    spans=[(call,6),(later,6),(cave,len(payload)),(storage,SAMPLE_BYTES)]+release_spans+[(v,4) for v in sorted(slots)]
    nonoverlap(spans,PatchError)
    key=f"allocation-order-{call:x}-{later:x}"
    parts=[("code",cave,pad,payload),("first",call,a,b"\xe8"+_rel32(call,cave)+b"\x90"),("second",later,b,b"\xe8"+_rel32(later,cave+len(first))+b"\x90")]
    if release_part:parts.append(release_part)
    recipes=[Recipe(key+"-"+name,"Paired allocation order observation "+name,va,old,new,category="allocation order probe",group=key,depends_on=[key+"-"+other for other,*_ in parts if other!=name]) for name,va,old,new in parts]
    return recipes,{"later":later,"slot":slot,"ordinal":o,"later_slot":slot2,"later_ordinal":o2,**extra},spans

def suggestions(res,limit=6,*,track_release=True):
    from .engine_discovery import PlacementIndex
    x=getattr(res,"xbe",None)
    if x is None:return []
    rows,limited=scan(x,res)
    if limited or not rows:return []
    idx=PlacementIndex(res);out=[]
    for r in sorted(rows,key=lambda r:(r.context!="surface_link",-r.later_size,r.earlier,r.later))[:32]:
        try:
            _,s,o=import_at(x,res,r.earlier);_,t,p=import_at(x,res,r.later)
            n=len(blob(r.earlier,s,r.earlier,o,1,track_release=track_release))+len(blob(r.later,t,r.earlier,p,2))
            avoid=[(r.earlier,r.earlier+6),(r.later,r.later+6)]+[(v,v+4) for v in {s,t}]
            if track_release:
                release,free_slot,_=release_identity(x,res,r.earlier,o)
                n+=len(release_blob(r.earlier,free_slot,r.earlier))
                avoid.extend([(release,release+6),(free_slot,free_slot+4)])
        except PatchError:continue
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            for storage in idx.find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=2):
                try:recipes,info,spans=build(x,res,r.earlier,r.later,cave,storage,track_release=track_release)
                except PatchError:continue
                out.append((r.earlier,cave,storage,recipes,info,spans))
                break
            else:continue
            break
        if len(out)>=limit:break
    return out

def validate(x,d):
    call,later,cave,storage,slot,slot2=(d.get(k) for k in ("call","later","cave","storage","slot","later_slot"))
    o,p=d.get("ordinal"),d.get("later_ordinal")
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (call,later,cave,storage,slot,slot2)) or call>=later or storage%4 or type(o)!=int or type(p)!=int or o not in (165,166) or p not in (165,166) or x.kernel_imports.get(slot)!=o or x.kernel_imports.get(slot2)!=p:raise DebugError("Invalid two-site allocator identity")
    track="release" in d or "release_slot" in d
    a=blob(cave,slot,storage,o,1,track_release=track);b=blob(cave+len(a),slot2,storage,p,2)
    hook=b"\xe8"+_rel32(call,cave)+b"\x90";other=b"\xe8"+_rel32(later,cave+len(a))+b"\x90"
    payload=a+b;extra=[];slots={slot,slot2}
    if track:
        release,free_slot=d.get("release"),d.get("release_slot")
        if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (release,free_slot)) or x.kernel_imports.get(free_slot)!=171:raise DebugError("Invalid release identity")
        expected=b"\xe8"+_rel32(release,cave+len(payload))+b"\x90"
        if x.read_va(release,6)!=expected:raise DebugError("Release hook differs")
        payload+=release_blob(cave+len(payload),free_slot,storage);extra=[(release,6)];slots.add(free_slot)
    if x.read_va(call,6)!=hook or x.read_va(later,6)!=other or x.read_va(cave,len(payload))!=payload or x.read_va(storage,SAMPLE_BYTES)!=bytes(SAMPLE_BYTES):raise DebugError("Allocation order probe bytes differ")
    spans=[(call,6),(later,6),(cave,len(payload)),(storage,SAMPLE_BYTES)]+extra+[(v,4) for v in sorted(slots)]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans[:4]):
        s=x.section_of_va(va)
        if not s or va+n>s.vaddr+min(s.vsize,s.raw_size) or (not s.executable if i<3 else not s.writable):raise DebugError("Invalid allocation trace section")
    for va,n in extra:
        sec=x.section_of_va(va)
        if not sec or not sec.executable or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):raise DebugError("Invalid release section")
    return hook,payload,other

def clean(sample):
    if not isinstance(sample,dict) or sample.get("mode")!=MODE:return None
    rows=sample.get("events");overflow=sample.get("overflow")
    if not isinstance(rows,list) or len(rows)>CAPACITY or type(overflow)!=bool or (overflow and len(rows)!=CAPACITY):return None
    tracking=sample.get("release_tracking",False)
    if type(tracking)!=bool:return None
    out=[];pending=[{},{}];entered=[0,0];returned=[0,0];failed=[0,0]
    live={};fault=False;matched=0;at_later=[];at_failure=[];peak=0
    for index,r in enumerate(rows):
        if not isinstance(r,dict):return None
        role,kind,size,null=(r.get(k) for k in ("site","event","requested_bytes","null_return"))
        if kind=="release":
            if not tracking or type(role)!=int or role!=1 or size is not None or null is not None:return None
            ref=r.get("allocation_event")
            if ref is not None and (type(ref)!=int or ref not in live):return None
            if ref is None:fault=True
            else:live.pop(ref);matched+=1
            out.append({"site":1,"event":"release","requested_bytes":None,"null_return":None,"allocation_event":ref})
            continue
        if type(role)!=int or role not in (1,2) or kind not in ("entry","return") or type(size)!=int or not 0<=size<=0xffffffff:return None
        i=role-1;p=pending[i]
        if kind=="entry":
            if null is not None:return None
            p[size]=p.get(size,0)+1;entered[i]+=1
        else:
            if type(null)!=bool or not p.get(size):return None
            p[size]-=1;returned[i]+=1;failed[i]+=int(null)
        if tracking:
            if role==1 and kind=="return" and not null:
                duplicate=r.get("duplicate_pointer")
                if type(duplicate)!=bool:return None
                if duplicate:fault=True
                live[index]=size;peak=max(peak,sum(live.values()))
            if role==2 and kind=="entry":at_later.append(sum(live.values()))
            if role==2 and kind=="return" and null:at_failure.append(sum(live.values()))
        row={"site":role,"event":kind,"requested_bytes":size,"null_return":null}
        if tracking and role==1 and kind=="return" and not null:row["duplicate_pointer"]=duplicate
        out.append(row)
    result={"mode":MODE,"events":out,"overflow":overflow,"entry_counts":entered,"return_counts":returned,"null_counts":failed}
    if tracking:
        valid=not (overflow or fault)
        result.update(release_tracking=True,lifetime_valid=valid,matched_releases=matched,
            first_site_live_requested_bytes=sum(live.values()) if valid else None,
            first_site_peak_requested_bytes=peak if valid else None,
            first_site_live_at_later_entries=at_later if valid else None,
            first_site_live_at_later_failures=at_failure if valid else None)
    if any(k in sample and sample[k]!=v for k,v in result.items() if k not in ("events",)):return None
    return result

def capture(read,storage,*,track_release=False):
    first=read(storage,HEADER)
    if len(first)!=HEADER:raise DebugError("Invalid allocation order header")
    n,overflow=struct.unpack("<II",first)
    if n>CAPACITY or overflow not in (0,1):raise DebugError("Invalid allocation order count")
    raw=read(storage+HEADER,n*RECORD) if n else b""
    if len(raw)!=n*RECORD or read(storage,HEADER)!=first or (n and read(storage+HEADER,n*RECORD)!=raw):raise DebugError("Allocation order trace changed; retry capture")
    rows=[];pointers={}
    for index,(marker,size,null,pointer) in enumerate(struct.iter_unpack("<IIII",raw)):
        if marker==5 and track_release:
            if size or null:raise DebugError("Invalid release observation")
            ref=pointers.pop(pointer,None) if pointer else None
            rows.append({"site":1,"event":"release","requested_bytes":None,"null_return":None,"allocation_event":ref})
            continue
        if marker not in (1,2,3,4) or null not in (0,1) or (marker%2 and null):raise DebugError("Uncommitted or invalid allocation observation")
        row={"site":(marker+1)//2,"event":"entry" if marker%2 else "return","requested_bytes":size,"null_return":None if marker%2 else bool(null)}
        if marker==2 and track_release:
            if bool(pointer)==bool(null):raise DebugError("Invalid first allocation pointer observation")
            if pointer:
                row["duplicate_pointer"]=pointer in pointers
                pointers[pointer]=index
        elif pointer:raise DebugError("Unexpected pointer observation")
        rows.append(row)
    result=clean({"mode":MODE,"events":rows,"overflow":bool(overflow),"release_tracking":track_release})
    if result is None:raise DebugError("Inconsistent allocation order observations")
    return result

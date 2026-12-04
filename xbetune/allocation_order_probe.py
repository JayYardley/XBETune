"""Bounded two-site entry/return observation trace, not a lifetime ledger.

No allocation changes or cross-call locks. Optional matched-release
tracking uses local pointers; optional pressure tracking calls an existing
statistics import after one selected null return. Record reservation order
is not exact kernel execution order; concurrency limits interpretation.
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
from . import allocation_pressure as P
PRESSURE_BYTES=P.SAMPLE_BYTES+4

def storage_bytes(stats=None):
    return SAMPLE_BYTES+(PRESSURE_BYTES if stats is not None else 0)

def emit_pressure(c,storage,stats,n):
    """EAX is the reserved record address; saved registers/flags on stack.
    Use a separate one-shot block: pressure sample then record index.
    Publish state last; no lock spans the statistics query.
    """
    dst=storage+SAMPLE_BYTES
    c.emit(b"\x83\x78\x08\x00")
    c.jump(b"\x0f\x84","pressure_done")
    c.emit(b"\x89\xc7\x31\xc0\xb9\x01\x00\x00\x00\xf0\x0f\xb1\x0d"+u32(dst))
    c.jump(b"\x0f\x85","pressure_restore")
    c.emit(b"\x89\xf8\x2d"+u32(storage+HEADER)+b"\xc1\xe8\x04\xa3"+u32(dst+P.SAMPLE_BYTES))
    for i in range(n):
        c.emit(b"\x8b\x44\x24"+bytes([40+4*i])+b"\xa3"+u32(dst+4+4*i))
    c.emit(b"\x83\xec\x24\x31\xc0")
    for off in range(4,36,4):c.emit(b"\x89\x44\x24"+bytes([off]))
    c.emit(b"\xc7\x04\x24"+u32(36)+b"\x54\xff\x15"+u32(stats))
    c.emit(b"\xa3"+u32(dst+24)+b"\x85\xc0")
    c.jump(b"\x0f\x85","pressure_publish")
    for src,off in ((4,28),(8,32),(20,36),(24,40),(28,44),(32,48)):
        c.emit(b"\x8b\x44\x24"+bytes([src])+b"\xa3"+u32(dst+off))
    c.label("pressure_publish")
    c.emit(b"\x83\xc4\x24\xc7\x05"+u32(dst)+u32(2))
    c.label("pressure_restore");c.emit(b"\x89\xf8")
    c.label("pressure_done")


def blob(cave,slot,storage,ordinal,role,*,track_release=False,stats=None):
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
        if role==2 and kind==2 and stats is not None:emit_pressure(c,storage,stats,n)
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

def build(x,res,call,later,cave,storage,*,track_release=False,track_pressure=False):
    if storage%4 or call>=later:raise PatchError("Invalid paired allocation placement")
    a,slot,o=import_at(x,res,call);b,slot2,o2=import_at(x,res,later)
    first=blob(cave,slot,storage,o,1,track_release=track_release)
    stats=P.stats_slot(x) if track_pressure else None
    second=blob(cave+len(first),slot2,storage,o2,2,stats=stats)
    payload=first+second
    extra={};release_part=None;release_spans=[];slots={slot,slot2}
    if stats is not None:extra["stats_slot"]=stats;slots.add(stats)
    if track_release:
        release,free_slot,old=release_identity(x,res,call,o)
        release_part=("release",release,old,b"\xe8"+_rel32(release,cave+len(payload))+b"\x90")
        payload+=release_blob(cave+len(payload),free_slot,storage)
        extra.update(release=release,release_slot=free_slot);release_spans=[(release,6)];slots.add(free_slot)
    pad=storage_check(x,res,cave,len(payload),exec=True)
    storage_check(x,res,storage,storage_bytes(stats),write=True)
    spans=[(call,6),(later,6),(cave,len(payload)),(storage,storage_bytes(stats))]+release_spans+[(v,4) for v in sorted(slots)]
    nonoverlap(spans,PatchError)
    key=f"allocation-order-{call:x}-{later:x}"
    parts=[("code",cave,pad,payload),("first",call,a,b"\xe8"+_rel32(call,cave)+b"\x90"),("second",later,b,b"\xe8"+_rel32(later,cave+len(first))+b"\x90")]
    if release_part:parts.append(release_part)
    recipes=[Recipe(key+"-"+name,"Paired allocation order observation "+name,va,old,new,category="allocation order probe",group=key,depends_on=[key+"-"+other for other,*_ in parts if other!=name]) for name,va,old,new in parts]
    return recipes,{"later":later,"slot":slot,"ordinal":o,"later_slot":slot2,"later_ordinal":o2,**extra},spans

def suggestions(res,limit=6,*,track_release=True,track_pressure=False):
    from .engine_discovery import PlacementIndex
    x=getattr(res,"xbe",None)
    if x is None:return []
    try:stats=P.stats_slot(x) if track_pressure else None
    except PatchError:return []
    rows,limited=scan(x,res)
    if limited or not rows:return []
    idx=PlacementIndex(res);out=[]
    for r in sorted(rows,key=lambda r:(r.context!="surface_link",-r.later_size,r.earlier,r.later))[:32]:
        try:
            _,s,o=import_at(x,res,r.earlier);_,t,p=import_at(x,res,r.later)
            n=len(blob(r.earlier,s,r.earlier,o,1,track_release=track_release))+len(blob(r.later,t,r.earlier,p,2,stats=stats))
            avoid=[(r.earlier,r.earlier+6),(r.later,r.later+6)]+[(v,v+4) for v in {s,t}]
            if stats is not None:avoid.append((stats,stats+4))
            if track_release:
                release,free_slot,_=release_identity(x,res,r.earlier,o)
                n+=len(release_blob(r.earlier,free_slot,r.earlier))
                avoid.extend([(release,release+6),(free_slot,free_slot+4)])
        except PatchError:continue
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            for storage in idx.find(storage_bytes(stats),writable=True,exclude=avoid+[(cave,cave+n)],limit=2):
                try:recipes,info,spans=build(x,res,r.earlier,r.later,cave,storage,track_release=track_release,track_pressure=track_pressure)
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
    stats=d.get("stats_slot")
    if "stats_slot" in d:
        if type(stats)!=int or not 0x10000<=stats<0x80000000 or x.kernel_imports.get(stats)!=181 or [v for v,o in x.kernel_imports.items() if o==181]!=[stats]:raise DebugError("Invalid statistics import identity")
    a=blob(cave,slot,storage,o,1,track_release=track);b=blob(cave+len(a),slot2,storage,p,2,stats=stats)
    hook=b"\xe8"+_rel32(call,cave)+b"\x90";other=b"\xe8"+_rel32(later,cave+len(a))+b"\x90"
    payload=a+b;extra=[];slots={slot,slot2}
    if stats is not None:slots.add(stats)
    if track:
        release,free_slot=d.get("release"),d.get("release_slot")
        if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (release,free_slot)) or x.kernel_imports.get(free_slot)!=171:raise DebugError("Invalid release identity")
        expected=b"\xe8"+_rel32(release,cave+len(payload))+b"\x90"
        if x.read_va(release,6)!=expected:raise DebugError("Release hook differs")
        payload+=release_blob(cave+len(payload),free_slot,storage);extra=[(release,6)];slots.add(free_slot)
    if x.read_va(call,6)!=hook or x.read_va(later,6)!=other or x.read_va(cave,len(payload))!=payload or x.read_va(storage,storage_bytes(stats))!=bytes(storage_bytes(stats)):raise DebugError("Allocation order probe bytes differ")
    spans=[(call,6),(later,6),(cave,len(payload)),(storage,storage_bytes(stats))]+extra+[(v,4) for v in sorted(slots)]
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
    pressure_tracking=sample.get("pressure_tracking",False)
    if type(pressure_tracking)!=bool:return None
    if pressure_tracking:
        from .reports import clean_allocation_pressure
        evidence=sample.get("failure_pressure")
        later_failures=[i for i,r in enumerate(out) if r["site"]==2 and r["event"]=="return" and r["null_return"]]
        if evidence is None:
            if later_failures:return None
            result.update(pressure_tracking=True,failure_pressure=None)
        else:
            if not isinstance(evidence,dict):return None
            i=evidence.get("event_index")
            if type(i)!=int or i not in later_failures:return None
            stats=clean_allocation_pressure(evidence.get("statistics"))
            if not stats or not stats["failure_observed"] or stats["requested_bytes"]!=out[i]["requested_bytes"]:return None
            result.update(pressure_tracking=True,failure_pressure={"event_index":i,"statistics":stats})
    elif "failure_pressure" in sample:return None
    # Derived values are checked, nested pressure evidence is sanitized.
    if any(k in sample and sample[k]!=v for k,v in result.items() if k not in ("events","failure_pressure")):return None
    return result

def capture(read,storage,*,track_release=False,pressure_ordinal=None):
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
    sample={"mode":MODE,"events":rows,"overflow":bool(overflow),"release_tracking":track_release}
    if pressure_ordinal is not None:
        from .reports import clean_allocation_pressure
        dst=storage+SAMPLE_BYTES
        pressure=read(dst,PRESSURE_BYTES)
        if len(pressure)!=PRESSURE_BYTES or read(dst,PRESSURE_BYTES)!=pressure or read(storage,HEADER)!=first or (n and read(storage+HEADER,n*RECORD)!=raw):raise DebugError("Pressure trace changed during capture")
        stats=P.summarize(pressure[:P.SAMPLE_BYTES],pressure_ordinal)
        index=struct.unpack_from("<I",pressure,P.SAMPLE_BYTES)[0]
        evidence=None
        if stats["failure_observed"]:
            cleaned=clean_allocation_pressure({"mode":"allocation_pressure","allocator_ordinal":pressure_ordinal,**stats})
            if cleaned is None:raise DebugError("Invalid failure pressure statistics")
            evidence={"event_index":index,"statistics":cleaned}
        elif index:raise DebugError("Unexpected pressure event index")
        sample.update(pressure_tracking=True,failure_pressure=evidence)
    result=clean(sample)
    if result is None:raise DebugError("Inconsistent allocation order observations")
    return result

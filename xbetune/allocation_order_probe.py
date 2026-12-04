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

def blob(cave,slot,storage,ordinal,role):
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

def build(x,res,call,later,cave,storage):
    if storage%4 or call>=later:raise PatchError("Invalid paired allocation placement")
    a,slot,o=import_at(x,res,call);b,slot2,o2=import_at(x,res,later)
    first=blob(cave,slot,storage,o,1)
    second=blob(cave+len(first),slot2,storage,o2,2)
    payload=first+second
    pad=storage_check(x,res,cave,len(payload),exec=True)
    storage_check(x,res,storage,SAMPLE_BYTES,write=True)
    spans=[(call,6),(later,6),(cave,len(payload)),(storage,SAMPLE_BYTES)]+[(v,4) for v in sorted({slot,slot2})]
    nonoverlap(spans,PatchError)
    key=f"allocation-order-{call:x}-{later:x}"
    parts=[("code",cave,pad,payload),("first",call,a,b"\xe8"+_rel32(call,cave)+b"\x90"),("second",later,b,b"\xe8"+_rel32(later,cave+len(first))+b"\x90")]
    recipes=[Recipe(key+"-"+name,"Paired allocation order observation "+name,va,old,new,category="allocation order probe",group=key,depends_on=[key+"-"+other for other,*_ in parts if other!=name]) for name,va,old,new in parts]
    return recipes,{"later":later,"slot":slot,"ordinal":o,"later_slot":slot2,"later_ordinal":o2},spans

def suggestions(res,limit=6):
    from .engine_discovery import PlacementIndex
    x=getattr(res,"xbe",None)
    if x is None:return []
    rows,limited=scan(x,res)
    if limited or not rows:return []
    idx=PlacementIndex(res);out=[]
    for r in sorted(rows,key=lambda r:(r.context!="surface_link",-r.later_size,r.earlier,r.later))[:32]:
        try:
            _,s,o=import_at(x,res,r.earlier);_,t,p=import_at(x,res,r.later)
            n=len(blob(r.earlier,s,r.earlier,o,1))+len(blob(r.later,t,r.earlier,p,2))
        except PatchError:continue
        avoid=[(r.earlier,r.earlier+6),(r.later,r.later+6)]+[(v,v+4) for v in {s,t}]
        for cave in idx.find(n,executable=True,exclude=avoid,limit=3):
            for storage in idx.find(SAMPLE_BYTES,writable=True,exclude=avoid+[(cave,cave+n)],limit=2):
                try:recipes,info,spans=build(x,res,r.earlier,r.later,cave,storage)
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
    a=blob(cave,slot,storage,o,1);b=blob(cave+len(a),slot2,storage,p,2)
    hook=b"\xe8"+_rel32(call,cave)+b"\x90";other=b"\xe8"+_rel32(later,cave+len(a))+b"\x90"
    if x.read_va(call,6)!=hook or x.read_va(later,6)!=other or x.read_va(cave,len(a+b))!=a+b or x.read_va(storage,SAMPLE_BYTES)!=bytes(SAMPLE_BYTES):raise DebugError("Allocation order probe bytes differ")
    spans=[(call,6),(later,6),(cave,len(a+b)),(storage,SAMPLE_BYTES)]+[(v,4) for v in sorted({slot,slot2})]
    nonoverlap(spans,DebugError)
    for i,(va,n) in enumerate(spans[:4]):
        s=x.section_of_va(va)
        if not s or va+n>s.vaddr+min(s.vsize,s.raw_size) or (not s.executable if i<3 else not s.writable):raise DebugError("Invalid allocation trace section")
    return hook,a+b,other

def clean(sample):
    if not isinstance(sample,dict) or sample.get("mode")!=MODE:return None
    rows=sample.get("events");overflow=sample.get("overflow")
    if not isinstance(rows,list) or len(rows)>CAPACITY or type(overflow)!=bool or (overflow and len(rows)!=CAPACITY):return None
    out=[];pending=[{},{}];entered=[0,0];returned=[0,0];failed=[0,0]
    for r in rows:
        if not isinstance(r,dict):return None
        role,kind,size,null=(r.get(k) for k in ("site","event","requested_bytes","null_return"))
        if type(role)!=int or role not in (1,2) or kind not in ("entry","return") or type(size)!=int or not 0<=size<=0xffffffff:return None
        i=role-1;p=pending[i]
        if kind=="entry":
            if null is not None:return None
            p[size]=p.get(size,0)+1;entered[i]+=1
        else:
            if type(null)!=bool or not p.get(size):return None
            p[size]-=1;returned[i]+=1;failed[i]+=int(null)
        out.append({"site":role,"event":kind,"requested_bytes":size,"null_return":null})
    result={"mode":MODE,"events":out,"overflow":overflow,"entry_counts":entered,"return_counts":returned,"null_counts":failed}
    if any(k in sample and sample[k]!=v for k,v in result.items() if k not in ("events",)):return None
    return result

def capture(read,storage):
    first=read(storage,HEADER)
    if len(first)!=HEADER:raise DebugError("Invalid allocation order header")
    n,overflow=struct.unpack("<II",first)
    if n>CAPACITY or overflow not in (0,1):raise DebugError("Invalid allocation order count")
    raw=read(storage+HEADER,n*RECORD) if n else b""
    if len(raw)!=n*RECORD or read(storage,HEADER)!=first or (n and read(storage+HEADER,n*RECORD)!=raw):raise DebugError("Allocation order trace changed; retry capture")
    rows=[]
    for marker,size,null,reserved in struct.iter_unpack("<IIII",raw):
        if marker not in (1,2,3,4) or reserved or null not in (0,1) or (marker%2 and null):raise DebugError("Uncommitted or invalid allocation observation")
        rows.append({"site":(marker+1)//2,"event":"entry" if marker%2 else "return","requested_bytes":size,"null_return":None if marker%2 else bool(null)})
    result=clean({"mode":MODE,"events":rows,"overflow":bool(overflow)})
    if result is None:raise DebugError("Inconsistent allocation order observations")
    return result

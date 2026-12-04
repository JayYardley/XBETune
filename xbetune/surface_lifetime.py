"""Reviewed bounded two-site surface lifetime trace.

Only a unique conventional CreateImageSurface and D3DResource_Release
pair with an explicitly reviewed absolute output slot is supported.
Record completion order, never dereference resource pointers, and withhold
totals on overlap, truncation, ambiguous pointer identity or unknown format.
"""
import struct
from .patch import PatchError
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import direct_target,stack_abi,storage_check
from .surface_runtime_probe import sites,probe_symbol,KINDS
from .disasm import parse_imm
from .display_compatibility import COLOR,DEPTH
from .patch import Recipe

CAPACITY=32
HEADER=16
ROW=24
SIZE=HEADER+CAPACITY*ROW
ACTIVE,FAULT,COUNT,RESERVED=range(0,HEADER,4)
FORMATS={**COLOR,**DEPTH}

def blob(cave,target,state,kind,output_slot,*,continuous=False):
    if continuous:
        from .surface_ledger import blob as ledger_blob
        return ledger_blob(cave,target,state,kind,output_slot)
    if kind not in (1,2) or state%4 or output_slot%4:raise PatchError("Invalid surface trace layout")
    c=Code(cave)
    def a(off):return u32(state+off)
    def fault():c.emit(b"\xf0\x83\x0d"+a(FAULT)+b"\x01")
    # Track overlap without blocking or holding a lock across engine calls.
    c.emit(b"\x9c\xf0\xff\x05"+a(ACTIVE)+b"\x83\x3d"+a(ACTIVE)+b"\x01")
    c.jump(b"\x0f\x84","entry_ok");fault();c.label("entry_ok");c.emit(b"\x9d")
    if kind==1:
        # Save the previous output slot value on our private stack. It is
        # a fixed reviewed mapped DWORD, not an arbitrary caller pointer.
        c.emit(b"\xff\x35"+u32(output_slot)+b"\xff\x74\x24\x14"*4)
    else:c.emit(b"\xff\x74\x24\x04")
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    c.emit(b"\x9c\x60")
    c.emit(b"\x83\x3d"+a(FAULT)+b"\x00");c.jump(b"\x0f\x85","done")
    c.emit(b"\x83\x3d"+a(ACTIVE)+b"\x01");c.jump(b"\x0f\x85","bad")
    c.emit(b"\xa1"+a(COUNT)+b"\x83\xf8"+bytes([CAPACITY]));c.jump(b"\x0f\x83","bad")
    c.emit(b"\x6b\xc0\x18\x05"+u32(state+HEADER)+b"\x89\xc7") # EDI=row
    c.emit(b"\xc7\x07"+u32(kind)+b"\x8b\x5c\x24\x1c\x89\x5f\x14")
    if kind==1:
        c.emit(b"\x81\x7c\x24\x38"+u32(output_slot));c.jump(b"\x0f\x85","bad")
        c.emit(b"\x8b\x44\x24\x2c\x89\x47\x08\x8b\x44\x24\x30\x89\x47\x0c\x8b\x44\x24\x34\x89\x47\x10")
        c.emit(b"\x85\xdb");c.jump(b"\x0f\x88","failed_create")
        c.emit(b"\xa1"+u32(output_slot)+b"\x85\xc0");c.jump(b"\x0f\x84","bad")
        c.emit(b"\x3b\x44\x24\x24");c.jump(b"\x0f\x84","bad")
        c.emit(b"\x89\x47\x04");c.jump(b"\xe9","publish")
        c.label("failed_create");c.emit(b"\xc7\x47\x04"+u32(0))
    else:
        c.emit(b"\x8b\x44\x24\x28\x89\x47\x04")
    c.label("publish");c.emit(b"\xff\x05"+a(COUNT));c.jump(b"\xe9","done")
    c.label("bad");fault()
    c.label("done");c.emit(b"\xf0\xff\x0d"+a(ACTIVE)+b"\x61\x9d")
    if kind==1:c.emit(b"\x8d\x64\x24\x04\xc2\x10\x00")
    else:c.emit(b"\xc2\x04\x00")
    return c.finish()

def output_slot_for(x,res,call):
    rows=res.disasm_function(call)
    i=next((i for i,r in enumerate(rows) if r[0]==call),-1)
    if i<4:raise PatchError("Requires four consecutive decoded immediate argument pushes")
    pushes=rows[i-4:i]
    for j,(va,n,m,o) in enumerate(pushes):
        if m!="push" or parse_imm(o) is None or va+n!=rows[i-3+j][0] or (j and va in res.branch_destinations):
            raise PatchError("Surface output slot is not a simple reviewed argument")
    slot=parse_imm(pushes[0][3])
    if slot%4 or not _data_slot(x,slot) or x.read_va(slot,4)!=bytes(4):
        raise PatchError("Requires a file-backed initially zero preloaded writable output slot")
    if any(slot<v+4 and v<slot+4 for v in x.kernel_imports):raise PatchError("Output slot overlaps a kernel import")
    return slot

def _data_slot(x,va):
    sec=x.section_of_va(va)
    return bool(sec and sec.flags&2 and sec.writable and not sec.executable and va+4<=sec.vaddr+min(sec.raw_size,sec.vsize))

def pair(x,res):
    a=sites(x,res,"creation");b=sites(x,res,"release_result")
    if len(a)!=1 or len(b)!=1:raise PatchError("Requires one recognized creation and release site; no ambiguous pairing")
    call,release=a[0],b[0];_,target=direct_target(x,res,call);_,free=direct_target(x,res,release)
    stack_abi(res,target,16);stack_abi(res,free,4)
    if target==free or any(lo<r<lo+5 for lo in (call,release) for r in set(res.xrefs)|set(res.branch_destinations)):
        raise PatchError("Ambiguous surface hook")
    return call,release,target,free,output_slot_for(x,res,call)

def recipes(x,res,cave,state,*,reviewed=False,continuous=False):
    size=storage_size(continuous)
    if reviewed is not True:raise PatchError("Explicit output-slot lifetime and ABI review required")
    call,release,target,free,slot=pair(x,res)
    a=blob(cave,target,state,1,slot,continuous=continuous);b=blob(cave+len(a),free,state,2,slot,continuous=continuous)
    spans=((call,5),(release,5),(cave,len(a+b)),(state,size),(slot,4),(target,1),(free,1))
    for i,(va,n) in enumerate(spans):
        if any(va<v+m and v<va+n for v,m in spans[:i]):raise PatchError("Surface trace spans overlap")
    for va,n in ((call,5),(release,5),(cave,len(a+b)),(target,1),(free,1)):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or not sec.executable or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):
            raise PatchError("Surface trace requires preloaded executable code")
    sec=x.section_of_va(state)
    if not _data_slot(x,state) or state+size>sec.vaddr+min(sec.raw_size,sec.vsize):raise PatchError("Invalid surface trace data")
    pad=storage_check(x,res,cave,len(a+b),exec=True);storage_check(x,res,state,size,write=True)
    key="surface-lifetime"
    rows=[Recipe(key+"-code","Paired surface observation",cave,pad,a+b,category=key),
          Recipe(key+"-create","Observe creation result",call,x.read_va(call,5),b"\xe8"+_rel32(call,cave),category=key,depends_on=[key+"-code"]),
          Recipe(key+"-release","Observe release result",release,x.read_va(release,5),b"\xe8"+_rel32(release,cave+len(a)),category=key,depends_on=[key+"-code"])]
    return rows,{"call":call,"release":release,"surface_target":target,"release_target":free,"output_slot":slot,"cave":cave,"storage":state}

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Invalid surface trace length")
    active,fault,count,reserved=struct.unpack_from("<4I",raw)
    if active or reserved or fault not in (0,1) or count>CAPACITY:raise PatchError("Busy or invalid surface trace")
    live={};peak=0;created=failed=released=unmatched=0;unknown=False;invalid=bool(fault)
    for kind,ptr,w,h,fmt,result in struct.iter_unpack("<6I",raw[HEADER:HEADER+count*ROW]):
        if kind==1:
            if result&0x80000000:
                failed+=1
                if ptr:invalid=True
                continue
            created+=1
            if not ptr or ptr in live:invalid=True;continue
            n=w*h*FORMATS[fmt] if 1<=w<=4096 and 1<=h<=4096 and fmt in FORMATS else None
            if n is None:unknown=True
            live[ptr]=n
            if not unknown:peak=max(peak,sum(live.values()))
        elif kind==2 and not (w or h or fmt):
            if not ptr:invalid=True
            elif result==0:
                if ptr not in live:unmatched+=1;invalid=True
                else:released+=1;del live[ptr]
        else:invalid=True
    return {"mode":"surface_lifetime","events":count,"successful_creations":created,"failed_creations":failed,
            "matched_zero_release_returns":released,"unmatched_zero_release_returns":unmatched,
            "coverage_incomplete":invalid,"unknown_format_or_dimensions":unknown,
            "observed_live_resources":len(live) if not invalid else None,
            "nominal_live_pixel_bytes":sum(live.values()) if not invalid and not unknown else None,
            "nominal_peak_pixel_bytes":peak if not invalid and not unknown else None,
            "actual_gpu_bytes_verified":False,"complete_lifetime_verified":False}

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("Surface lifetime trace changed during capture")
    return summarize(raw)

def storage_size(continuous=False):
    if continuous:
        from .surface_ledger import SIZE as ledger_size
        return ledger_size
    return SIZE

def select(x,res,*,reviewed=False,continuous=False):
    from .engine_discovery import PlacementIndex
    call,release,target,free,slot=pair(x,res)
    n=len(blob(call,target,call,1,slot,continuous=continuous))+len(blob(call,free,call,2,slot,continuous=continuous))
    avoid=[(call,call+5),(release,release+5),(target,target+1),(free,free+1),(slot,slot+4)]
    idx=PlacementIndex(res)
    for cave in idx.find(n,executable=True,exclude=avoid,limit=12):
        for state in idx.find(storage_size(continuous),writable=True,exclude=avoid+[(cave,cave+n)],limit=12):
            try:return recipes(x,res,cave,state,reviewed=reviewed,continuous=continuous)
            except PatchError:continue
    raise PatchError("No verified unused paired surface trace storage")

def validate(x,d):
    continuous=d.get("mode")=="surface_ledger"
    size=storage_size(continuous)
    names=("call","release","surface_target","release_target","output_slot","cave","storage")
    if any(type(d.get(k))!=int or not 0x10000<=d[k]<0x80000000 for k in names):
        raise PatchError("Invalid paired surface descriptor")
    call,release,target,free,slot,cave,state=(d[k] for k in names)
    if slot%4 or state%4:raise PatchError("Invalid surface trace alignment")
    a=blob(cave,target,state,1,slot,continuous=continuous);b=blob(cave+len(a),free,state,2,slot,continuous=continuous)
    hook=b"\xe8"+_rel32(call,cave);other=b"\xe8"+_rel32(release,cave+len(a))
    spans=((call,5,True),(release,5,True),(cave,len(a+b),True),(state,size,False),
           (slot,4,False),(target,1,True),(free,1,True))
    for i,(va,n,execute) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or any(va<v+m and v<va+n for v,m,_ in spans[:i])):
            raise PatchError("Invalid paired surface trace span")
    if (x.read_va(call,5)!=hook or x.read_va(release,5)!=other or x.read_va(cave,len(a+b))!=a+b
        or x.read_va(state,size)!=bytes(size) or x.read_va(slot,4)!=bytes(4)):
        raise PatchError("Paired surface trace bytes differ")
    if any(slot<v+4 and v<slot+4 or state<v+4 and v<state+size for v in x.kernel_imports):
        raise PatchError("Paired surface trace intersects imports")
    return hook,a+b,other

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!="surface_lifetime":return None
    keys=("events","successful_creations","failed_creations","matched_zero_release_returns","unmatched_zero_release_returns")
    if any(type(v.get(k))!=int or not 0<=v[k]<=CAPACITY for k in keys):return None
    n,created,failed,matched,unmatched=(v[k] for k in keys)
    if created+failed+matched+unmatched>n or matched>created:return None
    bad=v.get("coverage_incomplete");unknown=v.get("unknown_format_or_dimensions")
    if (type(bad)!=bool or type(unknown)!=bool or unmatched and not bad or
        v.get("actual_gpu_bytes_verified") is not False or v.get("complete_lifetime_verified") is not False):return None
    live=v.get("observed_live_resources");current=v.get("nominal_live_pixel_bytes");peak=v.get("nominal_peak_pixel_bytes")
    if bad:
        if any(a is not None for a in (live,current,peak)):return None
    elif type(live)!=int or live!=created-matched:return None
    if bad or unknown:
        if current is not None or peak is not None:return None
    elif (type(current)!=int or type(peak)!=int or not 0<=current<=peak<=CAPACITY*4096*4096*4
          or not live and current or live and not current):return None
    return {k:v.get(k) for k in ("mode",*keys,"coverage_incomplete","unknown_format_or_dimensions",
         "observed_live_resources","nominal_live_pixel_bytes","nominal_peak_pixel_bytes",
         "actual_gpu_bytes_verified","complete_lifetime_verified")}

def prepare(path,out,*,reviewed=False,stopped=lambda:False,continuous=False):
    from pathlib import Path
    import json,shutil
    from .analysis import Analyzer
    from .xbe import Xbe
    from .stage_probe import descriptor
    if reviewed is not True:raise PatchError("Explicit paired resource review required")
    src=Path(path);out=Path(out)
    if not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists():
        raise PatchError("Choose a new isolated output directory")
    x=Xbe.load(str(src));res=Analyzer(x,learn=False,cancel=stopped).run()
    recs,d=select(x,res,reviewed=True,continuous=continuous);trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=x.sha256():raise PatchError("Cancelled or source changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        meta=descriptor(x,trial.xbe,exe.name,d["call"],d["cave"],d["storage"],"surface_ledger" if continuous else "surface_lifetime",pair_info=d)
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(meta,indent=2),encoding="utf-8")
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=meta["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return meta

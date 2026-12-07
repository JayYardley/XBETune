"""Finite selected FMV resource correlation, with no dynamic dereferences.

Read only the independently reconstructed fixed texture output slot.
Accessor and lock operands are observed, not modified. Lock return ABI
semantics are deliberately not inferred. Copy records are entry only.
Pointer identities stay in the local raw trace, never in sanitized output.
"""
import struct
from .patch import PatchError,Recipe
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import direct_target,stack_abi,storage_check
from .engine_discovery import PlacementIndex
from .surface_provenance import slot
from .texture_composite_paths import api
from . import fmv_selector,fmv_copy_flow,fmv_resource_link,fmv_copy_observation
from . import fmv_combined_observation as B

MODE="fmv_resource_trace"
CAPACITY=32
HEADER=16
ROW=32
SIZE=HEADER+CAPACITY*ROW
KEYS=("view_call","lock_call","copy_call","creation_target","view_target","lock_target","copy_target","texture_slot")
# Header: active, sticky overlap fault, published count, prefix full.
# Row: kind, seven DWORDs. No timestamps, no release or device boundaries.
def blob(cave,target,state,kind,texture_slot,*,rolling=False):
    if kind not in ((1,2,3,4,5) if rolling else (1,2,3,4)) or state%4 or texture_slot%4:
        raise PatchError("Invalid FMV trace layout")
    argc={1:7,2:2,3:4,4:7,5:1}[kind]
    c=Code(cave)
    def a(n):return u32(state+n)
    def fault():c.emit(b"\xf0\x83\x0d"+a(4)+b"\x01")
    def store(n,v):c.emit(b"\xc7\x47"+bytes([n])+u32(v))
    def stack(n,off):c.emit(b"\x8b\x44\x24"+bytes([off])+b"\x89\x47"+bytes([n]))
    # Shared active counter detects overlap across all selected sites.
    # No waiting, and no diagnostic lock is held across original calls.
    c.emit(b"\x9c\xf0\xff\x05"+a(0)+b"\x83\x3d"+a(0)+b"\x01")
    c.jump(b"\x0f\x84","entry");fault();c.label("entry");c.emit(b"\x9d")
    if kind==1:
        # Preserve pre-call value of the fixed mapped output DWORD.
        c.emit(b"\xff\x35"+u32(texture_slot))
        c.emit(b"\xff\x74\x24\x20"*7)
    elif kind!=4:
        c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    if kind!=4:c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    c.emit(b"\x9c\x60")
    c.emit(b"\x83\x3d"+a(4)+b"\x00");c.jump(b"\x0f\x85","done")
    c.emit(b"\x83\x3d"+a(0)+b"\x01");c.jump(b"\x0f\x85","bad")
    c.emit(b"\xa1"+a(8))
    if rolling:
        c.emit(b"\x83\xf8\xff");c.jump(b"\x0f\x84","bad")
        c.emit(b"\x83\xe0"+bytes([CAPACITY-1]))
    else:
        c.emit(b"\x83\xf8"+bytes([CAPACITY]));c.jump(b"\x0f\x83","full")
    c.emit(b"\xc1\xe0\x05\x05"+u32(state+HEADER)+b"\x89\xc7")
    for off in range(0,ROW,4):store(off,kind if not off else 0)
    if kind==1:
        # With the saved pre-call DWORD, original args begin at ESP+44.
        c.emit(b"\x81\x7c\x24\x44"+u32(texture_slot));c.jump(b"\x0f\x85","bad")
        for off,src in ((8,44),(12,48),(16,60),(20,28),(24,36)):stack(off,src)
        # Read the fixed reviewed slot only after a nonnegative HRESULT.
        c.emit(b"\xf7\x47\x14"+u32(0x80000000));c.jump(b"\x0f\x85","publish")
        c.emit(b"\xa1"+u32(texture_slot)+b"\x89\x47\x04")
    elif kind==2:
        for off,src in ((4,40),(8,44),(12,28)):stack(off,src)
    elif kind==3:
        for off,src in ((4,40),(8,44),(12,48),(16,52)):stack(off,src)
    elif kind==4:
        for off,src in ((4,44),(8,48),(12,52),(16,64),(20,56),(24,60)):stack(off,src)
    else:
        # D3DResource_Release: original argument and returned reference count.
        stack(4,40);stack(8,28)
    c.label("publish")
    if rolling:
        # One-based event sequence published with the ring row. Lifecycle
        # prefix retains creation, accessor and release, not lock/copy churn.
        c.emit(b"\xa1"+a(8)+b"\x40\x89\x47\x1c")
        if kind in (1,2,5):
            c.emit(b"\xa1"+a(12)+b"\x83\xf8"+bytes([CAPACITY]))
            c.jump(b"\x0f\x83","life_count")
            c.emit(b"\x89\xfe\xc1\xe0\x05\x05"+u32(state+SIZE)+b"\x89\xc7\xb9"+u32(8)+b"\xfc\xf3\xa5")
            c.label("life_count");c.emit(b"\xff\x05"+a(12))
    c.emit(b"\xff\x05"+a(8));c.jump(b"\xe9","done")
    c.label("full");c.emit(b"\xc7\x05"+a(12)+u32(1));c.jump(b"\xe9","done")
    c.label("bad");fault()
    c.label("done");c.emit(b"\xf0\xff\x0d"+a(0)+b"\x61\x9d")
    if kind==1:c.emit(b"\x8d\x64\x24\x04")
    if kind==4:c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    else:c.emit(b"\xc2"+struct.pack("<H",argc*4))
    return c.finish()

def discover(x,res,*,stopped=lambda:False,with_link=False):
    if res.xbe.sha256()!=x.sha256():raise PatchError("FMV analysis identity differs")
    a=fmv_selector.inspect(x,res,stopped=stopped)
    b=fmv_copy_flow.inspect(x,res,stopped=stopped)
    c=fmv_resource_link.inspect(x,res,a,b,stopped=stopped)
    rows=c.get("links",[])
    if stopped() or any(v.get("truncated") for v in (a,b,c)) or len(rows)!=1:
        raise PatchError("Requires one non-truncated FMV resource linkage")
    r=rows[0]
    if r.get("multiple_indexed_creation_leads") or r.get("multiple_indexed_accessor_leads"):
        raise PatchError("Ambiguous FMV resource linkage")
    calls=[r[k] for k in ("creation_call_va","accessor_call_va","lock_call_va","copy_call_va")]
    targets=[direct_target(x,res,v)[1] for v in calls]
    ct,vt,lt,bt=targets
    if api(res,ct)!="D3DDevice_CreateTexture" or api(res,vt)!="D3DTexture_GetSurfaceLevel2" or not fmv_copy_flow._lock_api(res,lt) or not fmv_copy_observation.check_target(res,bt):
        raise PatchError("Unsupported FMV trace ABI")
    for t,n in zip(targets[:3],(28,8,16)):stack_abi(res,t,n)
    if len(set(calls+targets))!=8 or any(v<j<v+5 for v in calls for j in set(res.xrefs)|set(res.branch_destinations)):
        raise PatchError("Ambiguous FMV hook sites")
    ts=r["texture_slot_va"]
    if slot(x,f"dword ptr [{ts:#x}]")!=ts or x.read_va(ts,4)!=bytes(4):
        raise PatchError("Requires initially zero mapped movie texture output slot")
    spec=dict(zip(("call","view_call","lock_call","copy_call","creation_target","view_target","lock_target","copy_target","texture_slot"),calls+targets+[ts]))
    return (spec,r) if with_link else spec

def payload(d):
    cave=d["cave"];parts=[];hooks=[]
    for kind,(ck,tk) in enumerate(zip(("call","view_call","lock_call","copy_call"),
        ("creation_target","view_target","lock_target","copy_target")),1):
        va=cave+sum(map(len,parts))
        parts.append(blob(va,d[tk],d["storage"],kind,d["texture_slot"]))
        hooks.append((d[ck],b"\xe8"+_rel32(d[ck],va)))
    return b"".join(parts),hooks

def check_spans(x,d,n):
    spans=[(d[k],5,True) for k in ("call","view_call","lock_call","copy_call")]
    spans += [(d[k],1,True) for k in ("creation_target","view_target","lock_target","copy_target")]
    spans += [(d["cave"],n,True),(d["storage"],SIZE,False),(d["texture_slot"],4,False)]
    for i,(va,size,execute) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable)
            or va+size>sec.vaddr+min(sec.vsize,sec.raw_size) or any(va<b+m and b<va+size for b,m,_ in spans[:i])):
            raise PatchError("Invalid overlapping or non-preloaded FMV trace spans")

def workspace_session(x,res,cave,state,spec):
    """Internal reserved workspace composition; rederive original hook set."""
    from .native_runtime_probe import workspace
    from .workspace_reuse import fits
    pair=workspace(x,res,cave,state,sub=True)
    if spec!=discover(x,res):raise PatchError("FMV trace discovery differs")
    d={**spec,"cave":cave,"storage":state}
    code,hooks=payload(d)
    if not fits(pair,cave,state,len(code),SIZE):raise PatchError("FMV trace workspace exhausted")
    check_spans(x,d,len(code))
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,state,SIZE,write=True)
    key="fmv-resource-trace"
    recs=[Recipe(key+"-code","Finite passive FMV resource trace",cave,pad,code,category="diagnostics")]
    recs.extend(Recipe(f"{key}-{i}","Observe original FMV call",va,x.read_va(va,5),hook,
        category="diagnostics",depends_on=[key+"-code"]) for i,(va,hook) in enumerate(hooks))
    return checked_session(x,recs),code,hooks

def select(x,res,*,stopped=lambda:False):
    base=discover(x,res,stopped=stopped)
    n=len(payload({**base,"cave":base["call"],"storage":base["texture_slot"]})[0])
    avoid=[(base[k],base[k]+5) for k in ("call","view_call","lock_call","copy_call")]
    avoid += [(base[k],base[k]+1) for k in ("creation_target","view_target","lock_target","copy_target")]
    avoid += [(base["texture_slot"],base["texture_slot"]+4)]
    idx=PlacementIndex(res)
    for cave in idx.find(n,executable=True,exclude=avoid,limit=12):
        for state in idx.find(SIZE,writable=True,exclude=avoid+[(cave,cave+n)],limit=12):
            if stopped():raise PatchError("FMV trace cancelled")
            if state%4:continue
            d={**base,"cave":cave,"storage":state}
            code,hooks=payload(d)
            try:
                check_spans(x,d,len(code))
                pad=storage_check(x,res,cave,len(code),exec=True)
                storage_check(x,res,state,SIZE,write=True)
            except PatchError:continue
            key="fmv-resource-trace"
            recs=[Recipe(key+"-code","Finite passive FMV resource trace",cave,pad,code,category=key)]
            for i,(va,hook) in enumerate(hooks):
                recs.append(Recipe(f"{key}-{i}","Observe original FMV call",va,x.read_va(va,5),hook,category=key,depends_on=[key+"-code"]))
            return recs,d
    raise PatchError("No disjoint preloaded FMV trace workspace")

def validate(x,d):
    if any(type(d.get(k))!=int or not 0x10000<=d[k]<0x80000000 for k in ("call","cave","storage",*KEYS)) or d["storage"]%4 or d["texture_slot"]%4:
        raise PatchError("Invalid FMV trace descriptor")
    code,hooks=payload(d);check_spans(x,d,len(code))
    if (any(x.read_va(va,5)!=h for va,h in hooks) or x.read_va(d["cave"],len(code))!=code
        or x.read_va(d["storage"],SIZE)!=bytes(SIZE) or x.read_va(d["texture_slot"],4)!=bytes(4)):
        raise PatchError("FMV trace payload differs")
    return hooks[0][1],code,hooks

def summarize(raw):
    if len(raw)!=SIZE:raise PatchError("Invalid FMV resource trace length")
    active,fault,n,full=struct.unpack_from("<4I",raw)
    if active or fault not in (0,1) or full not in (0,1) or n>CAPACITY or full and n!=CAPACITY:
        raise PatchError("Busy or invalid FMV resource trace")
    counts={"creations":0,"creation_failures":0,"views":0,"locks":0,"copies":0,
        "matched_view_returns":0,"matched_lock_returns":0,"ordered_copy_entries":0,"compatible_copy_entries":0,
        "ambiguous_events":0}
    compatible32=0
    tex=surf=None;dims=None;pending=False
    for kind,a,b,c,d,e,f,g in struct.iter_unpack("<8I",raw[HEADER:HEADER+n*ROW]):
        if kind==1 and g==0:
            if e&0x80000000:
                counts["creation_failures"]+=1
                if a:counts["ambiguous_events"]+=1
                tex=surf=dims=None;pending=False;continue
            counts["creations"]+=1
            # Only a changed, nonzero result from the initially zero slot.
            if not a or a==f or f or tex is not None or not (1<=b<=4096 and 1<=c<=4096):
                counts["ambiguous_events"]+=1;tex=surf=dims=None
            else:tex=a;surf=None;dims=(b,c,d)
            pending=False
        elif kind==2 and not (d or e or f or g):
            counts["views"]+=1;pending=False
            if tex is not None and a==tex and b==0 and c and c!=a:
                surf=c;counts["matched_view_returns"]+=1
            else:surf=None;counts["ambiguous_events"]+=1
        elif kind==3 and not (e or f or g):
            counts["locks"]+=1
            if pending:counts["ambiguous_events"]+=1
            pending=bool(surf is not None and a==surf and b and not c and not d)
            if pending:counts["matched_lock_returns"]+=1
            else:counts["ambiguous_events"]+=1
        elif kind==4 and not g:
            counts["copies"]+=1
            if pending and dims is not None:
                counts["ordered_copy_entries"]+=1
                w,h,fmt=dims
                if fmt in B.FORMATS:
                    flags,bpp=B.FORMATS[fmt]
                    if a and w*bpp<=b<2**31 and c==h and d==flags and not (e or f):
                        counts["compatible_copy_entries"]+=1
                        if fmt==0x1e:compatible32+=1
            else:counts["ambiguous_events"]+=1
            pending=False
        else:counts["ambiguous_events"]+=1;tex=surf=dims=None;pending=False
    return result(n,bool(fault),bool(full),counts,compatible32)

def result(n,fault,full,counts,compatible32=0):
    status="coverage_fault" if fault else "ambiguous_sequence" if counts["ambiguous_events"] else (
        "mixed_copy_compatibility" if 0<counts["compatible_copy_entries"]<counts["ordered_copy_entries"] else
        "selected_ordered_chain_observed" if counts["compatible_copy_entries"] else "insufficient_or_incompatible_observations")
    return {"mode":MODE,"events":n,"coverage_fault":fault,"prefix_full":full,"counts":counts,"compatible_32bit_copy_entries":compatible32,"status":status,
        "runtime_resource_identity_verified":False,"lock_success_verified":False,"copy_completed_verified":False,
        "complete_lifetime_verified":False,"physical_memory_verified":False,"patch_eligible":False}

def clean(v):
    if not isinstance(v,dict) or v.get("mode")!=MODE:return None
    n=v.get("events");fault=v.get("coverage_fault");full=v.get("prefix_full");c=v.get("counts")
    keys=("creations","creation_failures","views","locks","copies","matched_view_returns","matched_lock_returns",
        "ordered_copy_entries","compatible_copy_entries","ambiguous_events")
    if type(n)!=int or not 0<=n<=CAPACITY or type(fault)!=bool or type(full)!=bool or full and n!=CAPACITY:return None
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=n for k in keys):return None
    if sum(c[k] for k in keys[:5])>n or c["matched_view_returns"]>c["views"] or c["matched_lock_returns"]>c["locks"] or not c["compatible_copy_entries"]<=c["ordered_copy_entries"]<=min(c["copies"],c["matched_lock_returns"]):return None
    if c["matched_view_returns"] and not c["creations"] or c["matched_lock_returns"] and not c["matched_view_returns"]:return None
    for k in ("runtime_resource_identity_verified","lock_success_verified","copy_completed_verified","complete_lifetime_verified","physical_memory_verified","patch_eligible"):
        if v.get(k) is not False:return None
    compatible32=v.get("compatible_32bit_copy_entries",0)
    if type(compatible32)!=int or not 0<=compatible32<=c["compatible_copy_entries"]:return None
    return result(n,fault,full,{k:c[k] for k in keys},compatible32)

def capture(read,state):
    raw=read(state,SIZE)
    if raw!=read(state,SIZE):raise PatchError("FMV trace changed during capture")
    return summarize(raw)

def prepare(path,out,*,reviewed=False,stopped=lambda:False):
    import json,shutil
    from pathlib import Path
    from .analysis import Analyzer
    from .xbe import Xbe
    from .stage_probe import descriptor
    if reviewed is not True:raise PatchError("Explicit FMV trace review required")
    src=Path(path);out=Path(out)
    if not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists():raise PatchError("Choose a new isolated output directory")
    x=Xbe.load(str(src));res=Analyzer(x,learn=False,cancel=stopped).run()
    recs,d=select(x,res,stopped=stopped);trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=x.sha256():raise PatchError("Cancelled or source changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        meta=descriptor(x,trial.xbe,exe.name,d["call"],d["cave"],d["storage"],MODE,pair_info=d)
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(meta,indent=2),encoding="utf-8")
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=meta["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return meta

"""Reviewed, bounded render-target API observation.

Only conventional named SDK entry calls are supported. Capture arguments
without dereferencing resource pointers, modifying arguments, or allocating.
A binding request is not proof of successful binding; a creation request
is not proof that a surface exists. Raw pointers remain local to the guest.
"""
import argparse,json,struct,shutil
from pathlib import Path
from .patch import PatchError
from .xbe import Xbe
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import direct_target,stack_abi,hook_recipes
from .surface_provenance import symbol
from .engine_discovery import PlacementIndex

KINDS={"binding":("D3DDevice_SetRenderTarget",("pRenderTarget","pNewZStencil")),
       "creation":("D3DDevice_CreateImageSurface",("Width","Height","Format","ppBackBuffer")),
       "creation_result":("D3DDevice_CreateImageSurface",("Width","Height","Format","ppBackBuffer")),
       "release_result":("D3DResource_Release",("pThis",)),
       "fmv_texture_result":("D3DDevice_CreateTexture",("Width","Height","Levels","Usage","Format","Pool","ppTexture")),
       "fmv_copy_arguments":("BinkCopyToBuffer",("bink","dest","pitch","height","x","y","flags"))}
RESULT_KINDS=("creation_result","fmv_texture_result")
SIZE=32
LOCK,COUNT,CHANGES,FAULT,A,B,C,RESERVED=range(0,SIZE,4)
RESULT_SIZE=40
# For creation_result: COUNT is completed calls, CHANGES is successful
# HRESULT returns, A/B/C last successful request, RESERVED last HRESULT.
# Extra DWORDs: observation marker and reserved zero.
def size_for(kind):return RESULT_SIZE if kind in RESULT_KINDS else SIZE

def blob(cave,target,state,kind):
    if kind not in KINDS or state%4:raise PatchError("Invalid surface probe layout")
    if kind=="fmv_copy_arguments":
        from .fmv_copy_observation import blob as copy_blob
        return copy_blob(cave,target,state)
    if kind in RESULT_KINDS:return result_blob(cave,target,state,kind)
    if kind=="release_result":return release_blob(cave,target,state)
    c=Code(cave)
    def a(off):return u32(state+off)
    c.emit(b"\x9c\x60\xb8"+u32(1)+b"\x87\x05"+a(LOCK)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contention")
    c.emit(b"\x83\x3d"+a(COUNT)+b"\xff")
    c.jump(b"\x0f\x84","saturated")
    # Original return at ESP+36; arguments begin at ESP+40.
    c.emit(b"\x8b\x44\x24\x28\x8b\x54\x24\x2c")
    if kind=="creation":c.emit(b"\x8b\x4c\x24\x30")
    else:c.emit(b"\x31\xc9")
    c.emit(b"\x83\x3d"+a(COUNT)+b"\x00")
    c.jump(b"\x0f\x84","save")
    c.emit(b"\x3b\x05"+a(A));c.jump(b"\x0f\x85","changed")
    c.emit(b"\x3b\x15"+a(B));c.jump(b"\x0f\x85","changed")
    c.emit(b"\x3b\x0d"+a(C));c.jump(b"\x0f\x84","save")
    c.label("changed");c.emit(b"\xff\x05"+a(CHANGES))
    c.label("save")
    c.emit(b"\xa3"+a(A)+b"\x89\x15"+a(B)+b"\x89\x0d"+a(C)+b"\xff\x05"+a(COUNT))
    c.jump(b"\xe9","unlock")
    c.label("saturated");c.emit(b"\xc7\x05"+a(FAULT)+u32(1))
    c.label("unlock");c.emit(b"\xc7\x05"+a(LOCK)+u32(0))
    c.jump(b"\xe9","done")
    c.label("contention");c.emit(b"\xc7\x05"+a(FAULT)+u32(1))
    c.label("done");c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    return c.finish()

def result_blob(cave,target,state,kind="creation_result"):
    """Observe completed conventional HRESULT stdcall, without output dereference.
    ABI reference: Cxbx-Reloaded Direct3D9.h D3DDevice_CreateImageSurface.
    """
    c=Code(cave)
    def a(off):return u32(state+off)
    if kind not in RESULT_KINDS:raise PatchError("Unsupported completed creation ABI")
    argc=len(KINDS[kind][1])
    # Duplicate original arguments in reverse order, preserving registers
    # and flags. The original stdcall callee pops its copies.
    c.emit((b"\xff\x74\x24"+bytes([argc*4]))*argc)
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    # Preserve the original callee's result and flags across observation.
    c.emit(b"\x9c\x60\x89\xc3\xb8"+u32(1)+b"\x87\x05"+a(LOCK)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contention")
    c.emit(b"\x83\x3d"+a(COUNT)+b"\xff")
    c.jump(b"\x0f\x84","saturated")
    c.emit(b"\xff\x05"+a(COUNT)+b"\x89\x1d"+a(RESERVED)+b"\x85\xdb")
    c.jump(b"\x0f\x88","mark")
    # Original parameters are still in the caller's stack.
    fmt_offset=0x38 if kind=="fmv_texture_result" else 0x30
    c.emit(b"\xff\x05"+a(CHANGES)+b"\x8b\x44\x24\x28\x8b\x54\x24\x2c\x8b\x4c\x24"+bytes([fmt_offset]))
    c.emit(b"\xa3"+a(A)+b"\x89\x15"+a(B)+b"\x89\x0d"+a(C))
    c.label("mark");c.emit(b"\xc7\x05"+a(32)+u32(1))
    c.jump(b"\xe9","unlock")
    c.label("saturated");c.emit(b"\xc7\x05"+a(FAULT)+u32(1))
    c.label("unlock");c.emit(b"\xc7\x05"+a(LOCK)+u32(0))
    c.jump(b"\xe9","done")
    c.label("contention");c.emit(b"\xc7\x05"+a(FAULT)+u32(1))
    c.label("done");c.emit(b"\x61\x9d\xc2"+struct.pack("<H",argc*4))
    return c.finish()

def release_blob(cave,target,state):
    """Count completed ULONG reference-count returns at one reviewed site.
    Does not dereference, retain or log the resource pointer.
    """
    c=Code(cave)
    def a(off):return u32(state+off)
    c.emit(b"\xff\x74\x24\x04")
    c.emit(b"\xe8"+_rel32(cave+len(c.data),target))
    c.emit(b"\x9c\x60\x89\xc3\xb8"+u32(1)+b"\x87\x05"+a(LOCK)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contention")
    c.emit(b"\x83\x3d"+a(COUNT)+b"\xff")
    c.jump(b"\x0f\x84","saturated")
    c.emit(b"\xff\x05"+a(COUNT)+b"\x89\x1d"+a(A)+b"\x85\xdb")
    c.jump(b"\x0f\x85","unlock")
    c.emit(b"\xff\x05"+a(CHANGES))
    c.jump(b"\xe9","unlock")
    c.label("saturated");c.emit(b"\xc7\x05"+a(FAULT)+u32(1))
    c.label("unlock");c.emit(b"\xc7\x05"+a(LOCK)+u32(0))
    c.jump(b"\xe9","done")
    c.label("contention");c.emit(b"\xc7\x05"+a(FAULT)+u32(1))
    c.label("done");c.emit(b"\x61\x9d\xc2\x04\x00")
    return c.finish()

def probe_symbol(res,target):
    sy=getattr(res,"symbols",{}).get(target)
    if sy and not sy.ltcg and sy.base in ("D3DResource_Release","D3DDevice_CreateTexture") and sy.sig and sy.sig.get("conv")=="stdcall":
        return sy.base,tuple(p["name"] for p in sy.sig["params"])
    return symbol(res,target)

def fmv_sites(x,res,*,stopped=lambda:False):
    from . import fmv_selector,fmv_copy_flow,fmv_resource_link
    a=fmv_selector.inspect(x,res,stopped=stopped)
    b=fmv_copy_flow.inspect(x,res,stopped=stopped)
    links=fmv_resource_link.inspect(x,res,a,b,stopped=stopped)
    # A partial scan cannot establish a unique candidate.
    if stopped() or any(v.get("truncated") for v in (a,b,links)):return []
    rows=links.get("links",[])
    candidates={v["creation_call_va"] for v in rows}
    if len(rows)!=1 or len(candidates)!=1:return []
    if any(v.get("multiple_indexed_creation_leads") or v.get("multiple_indexed_accessor_leads") for v in rows):return []
    return sorted(candidates)

def sites(x,res,kind,*,stopped=lambda:False):
    if kind not in KINDS or res.xbe.sha256()!=x.sha256():
        raise PatchError("Select the exact analyzed XBE and supported surface API")
    if kind=="fmv_copy_arguments":
        from .fmv_copy_observation import sites as copy_sites
        return copy_sites(x,res,stopped=stopped)
    allowed=set(fmv_sites(x,res,stopped=stopped)) if kind=="fmv_texture_result" else None
    if allowed is not None and not allowed:return []
    candidates=set()
    for f in res.funcs.values():
        if stopped():return []
        for call,target in f.calls:
            if (allowed is None or call in allowed) and probe_symbol(res,target)==KINDS[kind]:
                candidates.add(call)
                if len(candidates)>64:raise PatchError("Too many ambiguous surface call sites")
    return sorted(candidates)

def recipes(x,res,call,cave,state,kind,*,stopped=lambda:False):
    if call not in sites(x,res,kind,stopped=stopped):raise PatchError("No exact conventional surface API symbol")
    return _selected_recipes(x,res,call,cave,state,kind)

def _selected_recipes(x,res,call,cave,state,kind):
    # Only internal placement callers may reuse the freshly derived site.
    old,target=direct_target(x,res,call)
    if kind=="fmv_copy_arguments":
        from .fmv_copy_observation import check_target
        recognized=check_target(res,target)
    else:
        stack_abi(res,target,4*len(KINDS[kind][1]))
        recognized=probe_symbol(res,target)==KINDS[kind]
    if not recognized or any(call<r<call+5 for r in set(res.xrefs)|set(res.branch_destinations)):
        raise PatchError("Ambiguous surface call instruction or ABI")
    payload=blob(cave,target,state,kind)
    for va,n,execute in ((call,5,True),(cave,len(payload),True),(state,size_for(kind),False),(target,1,True)):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or sec.executable!=execute or (not execute and not sec.writable)):
            raise PatchError("Requires disjoint preloaded code and writable data")
    return hook_recipes(x,res,call,cave,payload,"surface-observation",(state,bytes(size_for(kind))))

def select(x,res,kind,*,stopped=lambda:False):
    calls=sites(x,res,kind,stopped=stopped)
    if len(calls)!=1:raise PatchError("Requires one recognized surface call; ambiguous sites remain uninstrumented")
    call=calls[0];_,target=direct_target(x,res,call)
    n=len(blob(call,target,call,kind));idx=PlacementIndex(res)
    avoid=[(call,call+5),(target,target+1)]
    for cave in idx.find(n,executable=True,exclude=avoid,limit=12):
        for state in idx.find(size_for(kind),writable=True,exclude=avoid+[(cave,cave+n)],limit=12):
            if stopped():raise PatchError("Surface observation cancelled")
            try:return (call,cave,state,target),_selected_recipes(x,res,call,cave,state,kind)
            except (PatchError,ValueError):continue
    raise PatchError("No safe reviewed surface observation placement")

def validate(x,d):
    kind=d.get("surface_kind");call,cave,state,target=(d.get(k) for k in ("call","cave","storage","surface_target"))
    if kind not in KINDS or any(type(v)!=int or not 0x10000<=v<0x80000000 for v in (call,cave,state,target)) or state%4:
        raise PatchError("Invalid surface observation descriptor")
    stub=blob(cave,target,state,kind);hook=b"\xe8"+_rel32(call,cave)
    spans=((call,5,True),(cave,len(stub),True),(state,size_for(kind),False),(target,1,True))
    for i,(va,n,execute) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size) or any(va<b+m and b<va+n for b,m,_ in spans[:i])):
            raise PatchError("Invalid surface observation spans")
    if x.read_va(call,5)!=hook or x.read_va(cave,len(stub))!=stub or x.read_va(state,size_for(kind))!=bytes(size_for(kind)):
        raise PatchError("Surface observation payload differs")
    return hook,stub

def summarize(raw,kind):
    if kind not in KINDS or len(raw)!=size_for(kind):raise PatchError("Invalid surface sample")
    if kind=="fmv_copy_arguments":
        from .fmv_copy_observation import summarize as copy_summary
        return copy_summary(raw)
    if kind in RESULT_KINDS:return summarize_result(raw,kind)
    if kind=="release_result":return summarize_release(raw)
    lock,count,changes,fault,a,b,c,reserved=struct.unpack("<8I",raw)
    if lock or reserved or fault not in (0,1) or changes>max(0,count-1) or (not count and (a or b or c)) or (kind=="binding" and c):
        raise PatchError("Unstable or invalid surface sample")
    result={"surface_kind":kind,"observed_requests":count,"argument_changes":changes,
            "coverage_incomplete":bool(fault),"actual_render_target_verified":False}
    if kind=="binding":
        result.update(last_color_target_nonnull=bool(a) if count else None,last_depth_target_nonnull=bool(b) if count else None)
    else:
        dims=[a,b] if count and 1<=a<=4096 and 1<=b<=4096 else None
        result.update(last_requested_dimensions=dims,last_requested_format=c if dims else None)
    return result

def summarize_result(raw,kind="creation_result"):
    lock,count,success,fault,w,h,fmt,hr,marker,reserved=struct.unpack("<10I",raw)
    if (lock or reserved or fault not in (0,1) or success>count or marker!=int(bool(count))
        or (not count and hr) or (not success and (w or h or fmt)) or (count and not hr&0x80000000 and not success)
        or (count and hr&0x80000000 and success==count)):
        raise PatchError("Unstable or invalid completed surface sample")
    dims=[w,h] if success and 1<=w<=4096 and 1<=h<=4096 else None
    return {"surface_kind":kind,"completed_calls":count,"successful_hresult_returns":success,
            "failed_hresult_returns":count-success,"last_hresult":hr if count else None,
            "last_successful_request_dimensions":dims,"last_successful_request_format":fmt if dims else None,
            "coverage_incomplete":bool(fault),"actual_render_target_verified":False,
            "output_resource_verified":False}

def clean_result(v):
    n=v.get("completed_calls");ok=v.get("successful_hresult_returns");bad=v.get("failed_hresult_returns");hr=v.get("last_hresult")
    if (any(type(a)!=int or not 0<=a<=0xffffffff for a in (n,ok,bad)) or ok+bad!=n
        or (n and (type(hr)!=int or not 0<=hr<=0xffffffff)) or (not n and hr is not None)
        or (n and hr&0x80000000 and not bad) or (n and not hr&0x80000000 and not ok)
        or type(v.get("coverage_incomplete"))!=bool or v.get("actual_render_target_verified") is not False
        or v.get("output_resource_verified") is not False):return None
    dims=v.get("last_successful_request_dimensions");fmt=v.get("last_successful_request_format")
    if dims is not None:
        if not ok or not isinstance(dims,list) or len(dims)!=2 or any(type(a)!=int or not 1<=a<=4096 for a in dims) or type(fmt)!=int or not 0<=fmt<=0xffffffff:return None
    elif fmt is not None:return None
    keys=("surface_kind","completed_calls","successful_hresult_returns","failed_hresult_returns","last_hresult",
          "last_successful_request_dimensions","last_successful_request_format","coverage_incomplete",
          "actual_render_target_verified","output_resource_verified")
    return {"mode":"surface_observation",**{k:v.get(k) for k in keys}}

def summarize_release(raw):
    lock,count,zero,fault,last,b,c,reserved=struct.unpack("<8I",raw)
    if (lock or b or c or reserved or fault not in (0,1) or zero>count
        or (not count and last) or (count and last==0 and not zero)
        or (last!=0 and zero==count)):
        raise PatchError("Unstable or invalid resource release observation")
    return {"surface_kind":"release_result","completed_release_calls":count,
            "zero_reference_count_returns":zero,"last_reference_count":last if count else None,
            "coverage_incomplete":bool(fault),"actual_render_target_verified":False,
            "physical_memory_reclaimed_verified":False,"resource_identity_matched":False}

def clean_release(v):
    count=v.get("completed_release_calls");zero=v.get("zero_reference_count_returns");last=v.get("last_reference_count")
    if (type(count)!=int or not 0<=count<=0xffffffff or type(zero)!=int or not 0<=zero<=count
        or (count and (type(last)!=int or not 0<=last<=0xffffffff)) or (not count and last is not None)
        or (count and last==0 and not zero) or (count and last!=0 and zero==count)
        or type(v.get("coverage_incomplete"))!=bool or v.get("actual_render_target_verified") is not False
        or v.get("physical_memory_reclaimed_verified") is not False or v.get("resource_identity_matched") is not False):
        return None
    keys=("surface_kind","completed_release_calls","zero_reference_count_returns","last_reference_count",
          "coverage_incomplete","actual_render_target_verified","physical_memory_reclaimed_verified","resource_identity_matched")
    return {"mode":"surface_observation",**{k:v.get(k) for k in keys}}

def clean(v):
    """Fixed-field public observation, without addresses or arbitrary text."""
    if not isinstance(v,dict) or v.get("mode")!="surface_observation" or v.get("surface_kind") not in KINDS:return None
    kind=v["surface_kind"]
    if kind=="fmv_copy_arguments":
        from .fmv_copy_observation import clean as copy_clean
        return copy_clean(v)
    if kind in RESULT_KINDS:return clean_result(v)
    if kind=="release_result":return clean_release(v)
    n=v.get("observed_requests");changes=v.get("argument_changes")
    if (type(n)!=int or not 0<=n<=0xffffffff or type(changes)!=int or not 0<=changes<=max(0,n-1)
        or type(v.get("coverage_incomplete"))!=bool or v.get("actual_render_target_verified") is not False):return None
    out={"mode":"surface_observation","surface_kind":kind,"observed_requests":n,
         "argument_changes":changes,"coverage_incomplete":v["coverage_incomplete"],
         "actual_render_target_verified":False}
    if kind=="binding":
        for k in ("last_color_target_nonnull","last_depth_target_nonnull"):
            value=v.get(k)
            if (n and type(value)!=bool) or (not n and value is not None):return None
            out[k]=value
    else:
        dims=v.get("last_requested_dimensions");fmt=v.get("last_requested_format")
        if dims is not None:
            if not n or not isinstance(dims,list) or len(dims)!=2 or any(type(a)!=int or not 1<=a<=4096 for a in dims) or type(fmt)!=int or not 0<=fmt<=0xffffffff:return None
        elif fmt is not None:return None
        out.update(last_requested_dimensions=dims,last_requested_format=fmt)
    return out

def capture(read,state,kind):
    n=size_for(kind);a=read(state,n)
    if a!=read(state,n):raise PatchError("Surface sample changed during capture")
    return summarize(a,kind)

def prepare(path,out,kind,*,reviewed=False,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Explicit surface hook review required")
    from .analysis import Analyzer
    from .stage_probe import descriptor
    src=Path(path);out=Path(out)
    if not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists() or out.resolve()==src.resolve():
        raise PatchError("Choose an isolated new output folder")
    x=Xbe.load(str(src));res=Analyzer(x,learn=False,cancel=stopped).run()
    (call,cave,state,target),recs=select(x,res,kind,stopped=stopped)
    trial=checked_session(x,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=x.sha256():raise PatchError("Cancelled or source changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        d=descriptor(x,trial.xbe,exe.name,call,cave,state,"surface_observation",
                     pair_info={"surface_kind":kind,"surface_target":target})
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(d,indent=2),encoding="utf-8")
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=d["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return d

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("xbe");p.add_argument("out");p.add_argument("--kind",choices=KINDS,default="binding")
    p.add_argument("--reviewed",action="store_true")
    a=p.parse_args()
    print(json.dumps(prepare(a.xbe,a.out,a.kind,reviewed=a.reviewed),indent=2))
if __name__=="__main__":main()

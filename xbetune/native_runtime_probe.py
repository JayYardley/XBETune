"""Bounded original-mode runtime arena and surface observations.

Conventional Xbox D3D ABI/layout reference:
https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/D3D8/XbD3D8Types.h
Only independently recognized stdcall sites. No resource-object dereferences,
no GPU writes, no pointer export and no claim of complete resource lifetimes.
"""
import struct
from . import arena_capacity as AC,arena_highwater as AH,arena_multi as AM
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import direct_target,stack_abi,storage_check
from .workspace_reuse import reservation,subregion,fits
from .patch import PatchError,Recipe
from .xbdm_reader import DebugError

def arena_specs(x,res):
    if AC.scan(x,res)[1]:return []
    groups={}
    for store,bump,a in AH.writers(x,res):
        groups.setdefault(a.call,(a,[]))[1].append((store,bump))
    return [{"allocation_call_va":a.call,"capacity_bytes":a.capacity,
             "base":a.base,"cursor":a.cursor,"end":a.end,"stores":[list(p) for p in sorted(set(pairs))]}
            for a,pairs in sorted(groups.values(),key=lambda p:(-p[0].capacity,p[0].call))
            if 1<=len(set(pairs))<=AM.MAX_WRITERS and len({s for s,b in pairs})==len(set(pairs))
            and {b for s,b in pairs}==set(a.checked_bumps)]

def workspace(x,res,cave,state,*,sub=False):
    p=reservation(x)
    if not p or (not subregion(p,cave,state) if sub else (cave,state)!=(p[0].vaddr,p[1].vaddr)) or res.xbe.sha256()!=x.sha256():
        raise PatchError("Runtime probe requires exact reserved workspace")
    return p

def arena_size(spec):return AM.size(len(spec["stores"]))

def arena_session(x,res,cave,state,spec,input_sites=None,*,sub=False):
    p=workspace(x,res,cave,state,sub=sub)
    if spec not in arena_specs(x,res):raise PatchError("Arena identity or writer set changed")
    a=next(v for v in AC.scan(x,res)[0] if v.call==spec["allocation_call_va"])
    code,hooks,pad=AM.placement(x,res,a,[tuple(v) for v in spec["stores"]],cave,state)
    from . import native_input_probe as I
    n=arena_size(spec)
    if input_sites:
        code,hooks=I.append(x,res,cave,state+n,code,hooks,input_sites);n+=I.SIZE
        pad=storage_check(x,res,cave,len(code),exec=True)
        storage_check(x,res,state,n,write=True)
    if not fits(p,cave,state,len(code),n):raise PatchError("Arena workspace too small")
    recipes=[Recipe("runtime-arena-code","Observe arena high water",cave,pad,code,category="diagnostics")]
    recipes.extend(Recipe(f"runtime-arena-{i}","Observe checked writer",va,x.read_va(va,5),raw,category="diagnostics",depends_on=["runtime-arena-code"]) for i,(va,raw) in enumerate(hooks))
    return checked_session(x,recipes),code,hooks

def arena_decode(raw,spec):
    n=len(spec["stores"]);cap=spec["capacity_bytes"]
    if len(raw)!=arena_size(spec):raise DebugError("Incomplete arena sample")
    if n==1:
        out=AH.summarize(raw[:AH.SAMPLE_BYTES],cap)
        count=struct.unpack_from("<I",raw,AH.SAMPLE_BYTES)[0]
        if count!=out["observations"]:raise DebugError("Inconsistent arena writer count")
        out.update(writer_count=1,writer_observations=[count],observed_writers=int(count>0))
    else:out=AM.summarize(raw,cap,n)
    return {**out,"arena_call_va":spec["allocation_call_va"],"writer_store_vas":[v[0] for v in spec["stores"]]}

# API names, DWORD stack arguments; signature and decoded cleanup must agree.
APIS={"D3DSurface_GetDesc":2,"D3DDevice_SetRenderTarget":2,
      "D3DDevice_SetRenderTargetFast":3,"D3DDevice_CreateImageSurface":4,
      "D3DDevice_CreateTexture":7,"D3DDevice_CreateTexture2":7,
      "D3DTexture_GetSurfaceLevel":3,"D3DTexture_GetSurfaceLevel2":2,
      "D3DDevice_GetBackBuffer2":1,"D3DDevice_GetBackBuffer":3,
      "D3DDevice_SetViewport":1,"D3DResource_Release":1,
      "D3DDevice_GetRenderTarget2":0,"D3DDevice_GetDepthStencilSurface2":0,
      "D3DDevice_GetRenderTarget":1,"D3DDevice_GetDepthStencilSurface":1,
      "Direct3D_CreateDevice":6,"D3DDevice_Reset":1,"D3DDevice_CopyRects":5}
# Explicit public ABI adapters, not arbitrary fastcall inference.
# https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/D3D8/Direct3D9/Direct3D9.h
REG_APIS={"D3DDevice_GetBackBuffer2_0__LTCG_eax1":("D3DDevice_GetBackBuffer2",("eax",)),
          "D3DDevice_SetRenderTarget_0__LTCG_ecx1_eax2":("D3DDevice_SetRenderTarget",("ecx","eax"))}
MAX_SITES=12
HEADER=12
ROW=48

def surface_sites(x,res):
    by={}
    for f in sorted(res.funcs.values(),key=lambda v:v.va):
        for va,target in getattr(f,"calls",()):
            sy=getattr(res,"symbols",{}).get(target)
            name=getattr(sy,"base",None);sig=getattr(sy,"sig",None)
            if getattr(sy,"ltcg",False):
                from .optimized_abi import infer
                exact=getattr(sy,"name",None)
                if exact not in REG_APIS or REG_APIS[exact][0]!=name:continue
                proof=infer(res,target)
                if proof.get("status")!="signature_correlated" or proof.get("stack_bytes")!=0 or set(proof.get("register_live_ins",()))!=set(REG_APIS[exact][1]):continue
                name=exact;cleanup=0
            else:
                if name not in APIS or not sig or sig.get("conv")!="stdcall" or len(sig.get("params",()))!=APIS[name]:continue
                cleanup=4*APIS[name]
            try:
                _,actual=direct_target(x,res,va)
                if actual!=target:continue
                stack_abi(res,target,cleanup)
                sec=x.section_of_va(va)
                if not sec or not sec.flags&2 or va+5>sec.vaddr+min(sec.vsize,sec.raw_size):continue
                if any(va+i in res.branch_destinations or va+i in res.xrefs for i in range(1,5)):continue
            except (PatchError,ValueError,KeyError):continue
            by.setdefault(name,set()).add((va,target))
    # Cover distinct roles before adding more call sites. Never imply full coverage.
    chosen=[];budget=0
    for depth in range(MAX_SITES):
        for name in (*APIS,*REG_APIS):
            values=sorted(by.get(name,()))
            if depth<len(values):
                call,target=values[depth]
                cost=len(surface_blob(0x40000,target,0x50000,0x5000c,name))
                if budget+cost>4096:continue
                chosen.append([call,target,name]);budget+=cost
            if len(chosen)==MAX_SITES:return chosen
    return chosen

def surface_size(rows):return HEADER+ROW*len(rows)

def surface_blob(va,target,state,row,name):
    regs=REG_APIS.get(name)
    if regs:name,registers=regs
    argc=APIS[name];c=Code(va)
    if regs:
        # Zero-stack-argument callee: save original register arguments as
        # local DWORDs below the nested return address; don't change GPRs
        # or flags before calling it. Restore stack with LEA after POPFD.
        for reg in reversed(registers):c.emit({"eax":b"\x50","ecx":b"\x51"}[reg])
    else:
        for _ in range(argc):c.emit(b"\xff\x74\x24"+bytes([argc*4]))
    offset=36 if regs else 40
    c.emit(b"\xe8"+_rel32(va+len(c.data),target)+b"\x9c\x60")
    c.emit(b"\xb8"+u32(1)+b"\x87\x05"+u32(state)+b"\x85\xc0")
    c.jump(b"\x0f\x85","contended")
    c.emit(b"\x83\x3d"+u32(state+4)+b"\x00");c.jump(b"\x0f\x85","unlock")
    c.emit(b"\x83\x3d"+u32(state+8)+b"\xff");c.jump(b"\x0f\x84","fault")
    def save(off):c.emit(b"\xa3"+u32(row+off))
    def arg(i,off):
        c.emit(b"\x8b\x44\x24"+bytes([offset+4*i]));save(off)
    def ret(off):
        c.emit(b"\x8b\x44\x24\x1c");save(off)
    def ptr(i):
        c.emit(b"\x8b\x54\x24"+bytes([offset+4*i]))
        c.emit(b"\x81\xfa"+u32(0x10000));c.jump(b"\x0f\x82","fault")
        c.emit(b"\x81\xfa"+u32(0x7fffffe0));c.jump(b"\x0f\x87","fault")
        c.emit(b"\xf7\xc2"+u32(3));c.jump(b"\x0f\x85","fault")
    def field(offset,off):
        c.emit(b"\x8b\x42"+bytes([offset]));save(off)
    def success():
        c.emit(b"\x8b\x44\x24\x1c\x85\xc0");c.jump(b"\x0f\x88","publish")
    # Clear stale payload before recording a new event at the same call site.
    for off in range(8,ROW,4):c.emit(b"\xc7\x05"+u32(row+off)+u32(0))
    ret(36)
    if name=="D3DSurface_GetDesc":
        arg(0,8);ptr(1)
        for a,b in ((0,24),(12,28),(16,32),(20,16),(24,20)):field(a,b)
    elif name=="D3DDevice_CreateImageSurface":
        success();ptr(3);field(0,8);arg(0,16);arg(1,20);arg(2,24)
    elif name=="D3DDevice_CreateTexture":
        success();ptr(6);field(0,8);arg(0,16);arg(1,20);arg(2,40);arg(3,12);arg(4,24)
    elif name=="D3DDevice_CreateTexture2":
        ret(8);arg(0,16);arg(1,20);arg(2,28);arg(3,40);arg(4,12);arg(5,24);arg(6,44)
    elif name=="D3DTexture_GetSurfaceLevel":
        success();ptr(2);field(0,8);arg(0,12);arg(1,40)
    elif name=="D3DTexture_GetSurfaceLevel2":
        ret(8);arg(0,12);arg(1,40)
    elif name=="D3DDevice_GetBackBuffer":
        ptr(2);field(0,8);arg(0,40);arg(1,44)
    elif name in ("D3DDevice_GetRenderTarget","D3DDevice_GetDepthStencilSurface"):
        success();ptr(0);field(0,8)
    elif name in ("D3DDevice_SetRenderTarget","D3DDevice_SetRenderTargetFast"):arg(0,8);arg(1,12)
    elif name=="D3DDevice_CopyRects":
        arg(0,8);arg(3,12);arg(2,40)
    elif name=="D3DResource_Release":arg(0,8)
    elif name=="D3DDevice_SetViewport":
        ptr(0)
        for a,b in ((0,40),(4,44),(8,16),(12,20)):field(a,b)
    elif name in ("Direct3D_CreateDevice","D3DDevice_Reset"):
        success();ptr(4 if name=="Direct3D_CreateDevice" else 0)
        for a,b in ((0,16),(4,20),(8,24),(12,40)):field(a,b)
    else:
        ret(8)
        if argc:arg(0,40)
    c.label("publish")
    c.emit(b"\xff\x05"+u32(state+8)+b"\xa1"+u32(state+8));save(0)
    c.emit(b"\xff\x05"+u32(row+4));c.jump(b"\xe9","unlock")
    c.label("fault");c.emit(b"\xf0\x83\x0d"+u32(state+4)+b"\x02")
    c.label("unlock");c.emit(b"\xc7\x05"+u32(state)+u32(0));c.jump(b"\xe9","done")
    c.label("contended");c.emit(b"\xf0\x83\x0d"+u32(state+4)+b"\x01")
    c.label("done")
    c.emit(b"\x61\x9d")
    if regs:c.emit(b"\x8d\x64\x24"+bytes([4*len(registers)])+b"\xc3")
    else:c.emit(b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    return c.finish()

def surface_session(x,res,cave,state,rows,input_sites=None,*,sub=False,exclude_calls=()):
    p=workspace(x,res,cave,state,sub=sub)
    if exclude_calls and not sub:raise PatchError("Surface exclusions require internal workspace composition")
    expected=[v for v in surface_sites(x,res) if v[0] not in exclude_calls]
    if not rows or rows!=expected:raise PatchError("Surface ABI or call set changed")
    code=bytearray();hooks=[];recipes=[]
    for i,(call,target,name) in enumerate(rows):
        va=cave+len(code)
        code.extend(surface_blob(va,target,state,state+HEADER+i*ROW,name))
        hook=b"\xe8"+_rel32(call,va);hooks.append((call,hook))
        recipes.append(Recipe(f"runtime-surface-{i}","Observe "+name,call,x.read_va(call,5),hook,category="diagnostics",depends_on=["runtime-surface-code"]))
    from . import native_input_probe as I
    n=surface_size(rows)
    if input_sites:
        code,hooks=I.append(x,res,cave,state+n,code,hooks,input_sites);n+=I.SIZE
        for i,(call,raw) in enumerate(hooks[len(rows):]):
            recipes.append(Recipe(f"runtime-input-{i}","Observe successful controller poll",call,x.read_va(call,5),raw,category="diagnostics",depends_on=["runtime-surface-code"]))
    if not fits(p,cave,state,len(code),n):raise PatchError("Surface diagnostic workspace too small")
    pad=storage_check(x,res,cave,len(code),exec=True)
    storage_check(x,res,state,n,write=True)
    recipes.insert(0,Recipe("runtime-surface-code","Observe completed surface API calls",cave,pad,bytes(code),category="diagnostics"))
    return checked_session(x,recipes),bytes(code),hooks

def surface_decode(raw,rows):
    if len(raw)!=surface_size(rows):raise DebugError("Incomplete surface sample")
    lock,fault,seq=struct.unpack_from("<3I",raw)
    if lock or fault&~3:raise DebugError("Busy or invalid surface sample")
    events=[]
    for i,(call,target,name) in enumerate(rows):
        stamp,count,a,b,w,h,fmt,size,msaa,result,x,y=struct.unpack_from("<12I",raw,HEADER+i*ROW)
        if not count:continue
        if not 0<count<=stamp<=seq:raise DebugError("Invalid surface counters")
        canonical=REG_APIS[name][0] if name in REG_APIS else name
        events.append(dict(call=call,name=canonical,abi=name if name in REG_APIS else "stdcall",stamp=stamp,count=count,a=a,b=b,w=w,h=h,fmt=fmt,size=size,msaa=msaa,result=result,x=x,y=y))
    if sum(e["count"] for e in events)!=seq or len({e["stamp"] for e in events})!=len(events):raise DebugError("Inconsistent surface sequence")
    valid=lambda p:0x10000<=p<0x80000000 and p%4==0
    targets=[];viewports=[];ambiguities=0
    # Compare only events from a single coherent snapshot. A later reset or
    # observed final release invalidates earlier pointer relationships.
    boundary=max((e["stamp"] for e in events if e["name"] in ("Direct3D_CreateDevice","D3DDevice_Reset") and e["result"]<0x80000000),default=0)
    for d in events:
        if d["name"]!="D3DSurface_GetDesc" or not valid(d["a"]) or not 1<=d["w"]<=4096 or not 1<=d["h"]<=4096 or d["stamp"]<=boundary:continue
        p=d["a"]
        releases=[e["stamp"] for e in events if e["name"]=="D3DResource_Release" and e["a"]==p and e["result"]==0]
        cutoff=max([boundary]+releases)
        if d["stamp"]<=cutoff:continue
        origins=[e for e in events if e["a"]==p and e["stamp"]>cutoff and e["name"] in ("D3DDevice_CreateImageSurface","D3DDevice_GetBackBuffer2","D3DDevice_GetBackBuffer","D3DDevice_GetRenderTarget2","D3DDevice_GetDepthStencilSurface2","D3DDevice_GetRenderTarget","D3DDevice_GetDepthStencilSurface")]
        creates=[e for e in origins if e["name"]=="D3DDevice_CreateImageSurface" and (e["w"],e["h"],e["fmt"])==(d["w"],d["h"],d["fmt"])]
        # A new creation of the same pointer after this description can be
        # address reuse. Do not treat the old description as the new object.
        if any(e["name"]=="D3DDevice_CreateImageSurface" and e["stamp"]>d["stamp"] for e in origins):
            ambiguities+=1;continue
        binds=[(e,role) for e in events if e["name"] in ("D3DDevice_SetRenderTarget","D3DDevice_SetRenderTargetFast") and e["stamp"]>cutoff for field,role in (("a","color"),("b","depth")) if e[field]==p]
        if len({role for _,role in binds})>1:
            ambiguities+=1;continue
        for bind,role in binds:
            if not creates or len(creates)!=1 or creates[0]["stamp"]>min(bind["stamp"],d["stamp"]):continue
            targets.append({"descriptor_call_va":d["call"],"creation_call_va":creates[0]["call"],"binding_call_va":bind["call"],"role":role,
                            "dimensions":[d["w"],d["h"]],"format":d["fmt"],"descriptor_bytes":d["size"],"multisample_type":d["msaa"],"pointer_correlation_observed":True,"ownership_verified":False})
        # Track texture -> mip surface -> descriptor -> target binding.
        # Never equate a texture pointer with the surface object pointer.
        levels=[e for e in events if e["name"] in ("D3DTexture_GetSurfaceLevel","D3DTexture_GetSurfaceLevel2")
                and e["a"]==p and e["stamp"]>cutoff and e["x"]<=12 and valid(e["b"])]
        if len(levels)==1:
            level=levels[0];tex=level["b"]
            tex_cutoff=max([boundary]+[e["stamp"] for e in events if e["name"]=="D3DResource_Release" and e["a"]==tex and e["result"]==0])
            ts=[e for e in events if e["name"] in ("D3DDevice_CreateTexture","D3DDevice_CreateTexture2") and e["a"]==tex
                and e["stamp"]>tex_cutoff and e["stamp"]<=level["stamp"] and e["fmt"]==d["fmt"]
                and 1<=e["w"]<=4096 and 1<=e["h"]<=4096 and (e["x"]==0 or level["x"]<e["x"])
                and (max(1,e["w"]>>level["x"]),max(1,e["h"]>>level["x"]))==(d["w"],d["h"])]
            if len(ts)==1:
                texrow=ts[0]
                for bind,role in binds:
                    if level["stamp"]>min(bind["stamp"],d["stamp"]):continue
                    targets.append({"descriptor_call_va":d["call"],"creation_call_va":texrow["call"],
                        "binding_call_va":bind["call"],"level_call_va":level["call"],"mip_level":level["x"],"texture_backed":True,
                        "texture_dimensions":[texrow["w"],texrow["h"]],"role":role,"dimensions":[d["w"],d["h"]],
                        "format":d["fmt"],"descriptor_bytes":d["size"],"multisample_type":d["msaa"],
                        "pointer_correlation_observed":True,"ownership_verified":False})
        if any(e["name"] in ("D3DDevice_GetBackBuffer2","D3DDevice_GetBackBuffer") and e["x"]==0 and e["stamp"]<=d["stamp"] for e in origins):
            targets.append({"descriptor_call_va":d["call"],"role":"backbuffer","dimensions":[d["w"],d["h"]],"format":d["fmt"],"descriptor_bytes":d["size"],"multisample_type":d["msaa"],"pointer_correlation_observed":True,"ownership_verified":False})
    for e in events:
        if e["name"]=="D3DDevice_SetViewport" and e["stamp"]>boundary and 1<=e["w"]<=4096 and 1<=e["h"]<=4096:
            viewports.append({"call_va":e["call"],"dimensions":[e["w"],e["h"]],"origin":[e["x"],e["y"]]})
    # Report ambiguity explicitly; no guest pointers leave this decoder.
    return {"surface_graph_ambiguities":ambiguities,"surface_sites":[{"call_va":e["call"],"api":e["name"],"abi":e["abi"],"completed_calls":e["count"]} for e in events],
            "render_targets":targets,"runtime_viewports":viewports,"surface_event_count":seq,"fault_flags":fault,
            "observed_site_count":len(events),"scope":"Latest completed call per selected site; partial pointer correlation, no lifetime, raster or resize proof"}

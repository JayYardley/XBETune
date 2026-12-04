"""Static frame-lifecycle inventory and nominal persistent-resource budget.

No injected frame redirection is authorized by this analysis. A recognized
local call is not proof of exclusive access, complete call coverage or a
live target. Original SD titles do not need existing HD support.
"""
import struct
from .patch import PatchError
from .display_compatibility import COLOR,DEPTH

NAMES={"Direct3D_CreateDevice":("initialize",6),"D3DDevice_Reset":("reset",1),
       "D3DDevice_Release":("release",0),"D3DDevice_SetRenderTarget":("bind",2),
       "D3DDevice_GetBackBuffer":("backbuffer",3),"D3DDevice_GetBackBuffer2":("backbuffer",1),
       "D3DDevice_Present":("present",4),"D3DDevice_Swap":("present",1)}
MAX_FUNCTIONS=4096
MAX_CALLS=32768
MAX_ROWS=256

def budget(res):
    rows=[f.data for f in getattr(res,"findings",()) if f.category=="resolution_setup" and f.data.get("linked")]
    if len(rows)!=1:return {"available":False,"reason":"Require one linked source setup"}
    d=rows[0];fields=d.get("fields",{});w,h=d.get("width"),d.get("height")
    count=fields.get("BackBufferCount");fmt=fields.get("BackBufferFormat")
    depth=fields.get("EnableAutoDepthStencil");z=fields.get("AutoDepthStencilFormat")
    if ((w,h) not in ((640,480),(720,480),(640,576),(720,576)) or count not in (0,1,2,3)
        or fmt not in COLOR or depth not in (0,1) or (depth==1 and z not in DEPTH)
        or fields.get("MultiSampleType")!=0x11):
        return {"available":False,"reason":"Unresolved source dimensions, buffer count, format, depth or non-MSAA layout"}
    bpp=COLOR[fmt];zbpp=DEPTH[z] if depth else 0;count=max(1,count)
    sd=w*h;hd=1280*720
    old=sd*(bpp*count+zbpp);native=hd*(bpp*count+zbpp)
    scene=sd*(bpp+zbpp);display=hd*bpp*count
    ideal=scene+display;retained=ideal+hd*zbpp
    return {"available":True,"source_dimensions":[w,h],"target_dimensions":[1280,720],
            "backbuffer_count_assumed":count,"original_nominal_bytes":old,
            "native_hd_nominal_bytes":native,"persistent_scene_nominal_bytes":scene,
            "hd_display_nominal_bytes":display,"replacement_depth_nominal_bytes":ideal,
            "retained_hd_depth_nominal_bytes":retained,
            "replacement_delta_vs_native_bytes":ideal-native,
            "retained_delta_vs_native_bytes":retained-native,
            "replacement_depth_requires_proof":True,"allocation_reuse_assumed":True,
            "excludes":["front buffers","pitch and alignment","driver allocations","other game resources","transition overlap"],
            "physical_memory_verified":False,"fits_stock_ram_verified":False}

def inventory(x,res,direct=()):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    from .symbols import SIGS
    symbols={}
    for va,s in getattr(res,"symbols",{}).items():
        if s.base not in NAMES or s.ltcg or not s.sig or s.sig.get("conv")!="stdcall":continue
        spec=SIGS.get(s.base,{})
        if tuple(p["name"] for p in s.sig.get("params",()))!=tuple(p["name"] for p in spec.get("params",())):continue
        role,n=NAMES[s.base]
        if len(s.sig.get("params",()))!=n:continue
        symbols[va]=(role,s.base)
    refs=getattr(res,"xrefs",{})
    funcs=sorted(getattr(res,"funcs",{}).items())
    out=[];seen=set();total=0;truncated=len(funcs)>MAX_FUNCTIONS
    for fn,f in funcs[:MAX_FUNCTIONS]:
        for call,target in f.calls:
            total+=1
            if total>MAX_CALLS:truncated=True;break
            if target not in symbols or call in seen:continue
            sec=x.section_of_va(call);tsec=x.section_of_va(target)
            if (not sec or not tsec or not sec.executable or not tsec.executable
                or not sec.flags&2 or not tsec.flags&2
                or not fn<=call<=fn+f.size-5 or call+5>sec.vaddr+min(sec.vsize,sec.raw_size)):
                continue
            if x.read_va(call,5)!=b"\xe8"+struct.pack("<i",target-call-5):continue
            role,name=symbols[target]
            interior=any(call+i in refs or call+i in getattr(res,"branch_destinations",()) for i in range(1,5))
            seen.add(call)
            out.append({"function_va":fn,"call_va":call,"target_va":target,"role":role,"api":name,
                        "interior_reference":interior})
            if len(out)>=MAX_ROWS:truncated=True;break
        if total>MAX_CALLS or len(out)>=MAX_ROWS:break
    counts={role:sum(r["role"]==role for r in out) for role,_ in NAMES.values()}
    by_call={r["call_va"]:r for r in out}
    pairs=[]
    for v in direct[:MAX_ROWS]:
        b=by_call.get(v["binding_call_va"]);p=by_call.get(v["presentation_call_va"])
        if (b and p and b["role"]=="bind" and p["role"]=="present"
            and b["function_va"]==p["function_va"]==v["function_va"]
            and b["call_va"]<v["draw_call_va"]<p["call_va"]
            and not b["interior_reference"] and not p["interior_reference"]):
            pairs.append({"function_va":v["function_va"],"scene_bind_call":b["call_va"],
                          "presentation_call":p["call_va"],"draw_call":v["draw_call_va"]})
    blockers=["render_thread_exclusivity_unverified","all_target_consumers_unverified","actual_presented_buffer_identity_unverified",
              "reset_release_ownership_unverified","persistent_gpu_resource_lifetime_unverified","remaining_pipeline_state_unverified"]
    if counts["present"]!=1:blockers.append("presentation_call_not_unique")
    if counts["initialize"]!=1:blockers.append("initialization_call_not_unique")
    if counts["reset"]:blockers.append("device_reset_path_requires_invalidation")
    if counts["release"]:blockers.append("device_release_path_requires_cleanup")
    if not pairs:blockers.append("no_exact_local_backbuffer_bind_draw_present_pair")
    if truncated:blockers.append("inventory_truncated")
    return {"schema":"xbetune-frame-lifecycle-v1","calls":out,"counts":counts,"local_frame_pairs":pairs,
            "truncated":truncated,"blockers":blockers,"nominal_budget":budget(res),
            "persistent_redirection_authorized":False,"hd_output_verified":False}

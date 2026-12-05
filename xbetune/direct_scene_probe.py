"""Reviewed SD-first allocation, target, state and offscreen draw experiments.

One-shot, no display mode change. Exercise temporary scene allocation,
selected restoration, or a separate offscreen textured draw.
Results are observations of selected APIs, not proof of HD compatibility.
"""
import struct
from .patch import PatchError
from .runtime_graphics import Code,u32,_rel32,checked_session
from .engine_experiments import direct_target,stack_abi,hook_recipes
from .engine_discovery import PlacementIndex
from .texture_composite_paths import api
from .display_compatibility import COLOR,DEPTH
from . import direct_scene_binding as B,direct_scene_state as S,direct_scene_draw as G,direct_scene_pixels as P,deferred_render_state as R,deferred_sampler_state as T,normalized_scene_state as N

# All private words initially zero. Pointers are transient and erased before
# committing a sample. The debugger must never export transient pointers.
STATUS,TEX_HR,DEPTH_HR,TEX,VIEW,DEPTH_PTR,OWNED,RELEASED,REF_DEPTH,REF_VIEW,REF_TEX,FAULT=range(0,48,4)
SIZE=48
SD=((640,480),(720,480),(640,576),(720,576))
COLOR_MAP={0x05:0x11,0x11:0x11,0x06:0x12,0x12:0x12,0x07:0x1e,0x1e:0x1e}
DEPTH_MAP={0x2a:0x2e,0x2b:0x2f,0x2c:0x30,0x2d:0x31,0x2e:0x2e,0x2f:0x2f,0x30:0x30,0x31:0x31}
APIS={"texture":("D3DDevice_CreateTexture",7),"view":("D3DTexture_GetSurfaceLevel2",2),
      "depth":("D3DDevice_CreateImageSurface",4),"release":("D3DResource_Release",1)}
RESULTS={2:"allocated_and_release_calls_returned",3:"texture_hresult_failure",4:"texture_null_output",
         5:"level_zero_null",6:"depth_hresult_failure",7:"depth_null_output",8:"ambiguous_handle_identity"}

def configuration(x,res):
    if res.xbe.sha256()!=x.sha256():raise PatchError("Analysis identity differs")
    rows=[f for f in res.findings if f.category=="resolution_setup" and f.data.get("linked")]
    if len(rows)!=1 or rows[0].data.get("branch_group") is not None:raise PatchError("Require one identified source presentation setup")
    d=rows[0].data;dims=(d.get("width"),d.get("height"));f=d.get("fields") or {}
    if dims not in SD or f.get("BackBufferFormat") not in COLOR_MAP or f.get("EnableAutoDepthStencil") not in (0,1):
        raise PatchError("Original SD dimensions or explicit formats are unresolved")
    color=COLOR_MAP[f["BackBufferFormat"]]
    depth=DEPTH_MAP.get(f.get("AutoDepthStencilFormat")) if f["EnableAutoDepthStencil"] else None
    if f["EnableAutoDepthStencil"] and depth is None:raise PatchError("Original depth semantics are unresolved")
    return {"dimensions":list(dims),"color_format":color,"depth_format":depth,
            "nominal_pixel_bytes":dims[0]*dims[1]*(COLOR[color]+(DEPTH[depth] if depth else 0))}

def stage_apis(binding):
    if binding is False:return {}
    if binding is True:return B.APIS
    if binding=="state":return S.APIS
    if binding in ("draw","normalized"):return G.APIS
    if binding in ("pixels","normalized_pixels"):return {**G.APIS,**P.APIS}
    if binding in ("render","sampler"):return {}
    raise PatchError("Unknown scene experiment stage")

def stage_mode(binding):
    stage_apis(binding)
    return "direct_scene_normalized_pixels" if binding=="normalized_pixels" else "direct_scene_normalized" if binding=="normalized" else "direct_scene_sampler" if binding=="sampler" else "direct_scene_render" if binding=="render" else "direct_scene_pixels" if binding=="pixels" else "direct_scene_draw" if binding=="draw" else "direct_scene_state" if binding=="state" else "direct_scene_binding" if binding else "direct_scene_allocation"

def targets(x,res,*,binding=False):
    from .graphics_contracts import inventory,drawing_blockers
    if binding in ("state","draw","pixels","render","sampler","normalized","normalized_pixels"):
        blockers=drawing_blockers(inventory(res))
        if blockers:raise PatchError("; ".join(blockers))
    from .symbols import SIGS
    cfg=configuration(x,res);out={}
    if binding is True or binding in ("draw","pixels","normalized","normalized_pixels"):cfg["restore_viewport_retry"]=True
    required={**APIS,**stage_apis(binding)}
    for k,(name,n) in required.items():
        if k=="depth" and cfg["depth_format"] is None and binding not in ("draw","pixels","normalized","normalized_pixels"):continue
        sig=SIGS[name];matches=[]
        for va,s in res.symbols.items():
            if s.base!=name or s.ltcg or not s.sig or s.sig.get("conv")!="stdcall":continue
            if tuple(p["name"] for p in s.sig.get("params",()))!=tuple(p["name"] for p in sig["params"]):continue
            sec=x.section_of_va(va)
            if not sec or not sec.executable or not sec.flags&2:continue
            stack_abi(res,va,4*n);matches.append(va)
        if len(matches)!=1:raise PatchError("Missing or ambiguous conventional API: "+name)
        out[k]=matches[0]
    if binding in ("render","normalized","normalized_pixels"):
        cfg["render_contract"]=R.discover(x,res)
        out["render_deferred"]=cfg["render_contract"]["setter"]
    if binding in ("sampler","normalized","normalized_pixels"):
        cfg["sampler_contract"]=T.discover(x,res)
        out["sampler_deferred"]=cfg["sampler_contract"]["setter"]
    if binding in ("normalized","normalized_pixels"):N.protected(cfg)
    if len(set(out.values()))!=len(out):raise PatchError("API identities overlap")
    calls=sorted({c for f in res.funcs.values() for c,t in f.calls if api(res,t) in ("D3DDevice_Present","D3DDevice_Swap")})
    if len(calls)!=1:raise PatchError("Require one recognized presentation CALL")
    call=calls[0];_,target=direct_target(x,res,call)
    name=api(res,target)
    if name not in ("D3DDevice_Present","D3DDevice_Swap"):raise PatchError("Presentation target differs")
    stack_abi(res,target,4 if name.endswith("Swap") else 16)
    if target in out.values():raise PatchError("Presentation target overlaps allocation API")
    return cfg,call,target,out,1 if name.endswith("Swap") else 4

def storage_size(binding=False):
    stage_apis(binding)
    return N.SIZE+P.SIZE-G.SIZE if binding=="normalized_pixels" else N.SIZE if binding=="normalized" else T.SIZE if binding=="sampler" else R.SIZE if binding=="render" else P.SIZE if binding=="pixels" else G.SIZE if binding=="draw" else S.SIZE if binding=="state" else B.SIZE if binding else SIZE

def blob(cave,target,state,apis,cfg,presentation_argc=1,*,binding=False):
    dims=tuple(cfg["dimensions"]);color=cfg["color_format"];depth=cfg["depth_format"]
    required=set(APIS)|set(stage_apis(binding))
    if binding in ("render","normalized","normalized_pixels"):required.add("render_deferred")
    if binding in ("sampler","normalized","normalized_pixels"):required.add("sampler_deferred")
    if depth is None and binding not in ("draw","pixels","normalized","normalized_pixels"):required.remove("depth")
    if (dims not in SD or color not in COLOR_MAP.values() or depth not in (None,*DEPTH_MAP.values())
        or presentation_argc not in (1,4) or state%4 or set(apis)!=required):
        raise PatchError("Invalid scene allocation probe configuration")
    c=Code(cave)
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def load(k):c.emit(b"\xa1"+a(k))
    def store(k):c.emit(b"\xa3"+a(k))
    def push(v):c.emit(b"\x68"+u32(v))
    def pushmem(k):c.emit(b"\xff\x35"+a(k))
    def call(k):c.emit(b"\xe8"+_rel32(cave+len(c.data),apis[k]))
    def fail(label,code):
        c.label(label);c.emit(b"\xbe"+u32(code));c.jump(b"\xe9","cleanup")
    def nonnull(k,label):
        load(k);c.emit(b"\x85\xc0");c.jump(b"\x0f\x84",label)
    # Do not allocate on partial/non-default presentation calls. Original
    # arguments start at saved stack + 40 (pushfd, pushad, return address).
    c.emit(b"\x9c\x60")
    for i in range(presentation_argc):
        c.emit(b"\x83\x7c\x24"+bytes([40+4*i])+b"\x00");c.jump(b"\x0f\x85","done")
    # Atomic one-shot claim. Reentrant calls do not wait or modify state.
    c.emit(b"\x31\xc0\xb9\x01\x00\x00\x00\xf0\x0f\xb1\x0d"+a(STATUS))
    c.jump(b"\x0f\x85","done")
    # Preserve x87/MMX/SSE and caller GPRs/flags across the borrowed APIs.
    c.emit(b"\x89\xe5\x83\xe4\xf0\x81\xec\x00\x02\x00\x00\x0f\xae\x04\x24\xfc")
    for v in (state+TEX,0,color,1,1,dims[1],dims[0]):push(v)
    call("texture");store(TEX_HR);c.emit(b"\x85\xc0");c.jump(b"\x0f\x88","tex_failed")
    nonnull(TEX,"tex_null");put(OWNED,1)
    push(0);pushmem(TEX);call("view");store(VIEW)
    c.emit(b"\x85\xc0");c.jump(b"\x0f\x84","view_null")
    c.emit(b"\x3b\x05"+a(TEX));c.jump(b"\x0f\x84","alias")
    put(OWNED,3)
    if depth is not None:
        for v in (state+DEPTH_PTR,depth,dims[1],dims[0]):push(v)
        call("depth");store(DEPTH_HR);c.emit(b"\x85\xc0");c.jump(b"\x0f\x88","depth_failed")
        nonnull(DEPTH_PTR,"depth_null")
        for k in (TEX,VIEW):
            c.emit(b"\x3b\x05"+a(k));c.jump(b"\x0f\x84","alias")
        put(OWNED,7)
    if binding is True:B.emit(c,state,apis,cfg,VIEW,DEPTH_PTR,TEX)
    elif binding=="state":S.emit(c,state,apis,cfg,TEX,VIEW,DEPTH_PTR)
    elif binding in ("draw","pixels","normalized","normalized_pixels"):G.emit(c,state,apis,cfg,TEX,VIEW,DEPTH_PTR,pixels=binding in ("pixels","normalized_pixels"),normalized=binding in ("normalized","normalized_pixels"))
    elif binding=="render":R.emit(c,state,apis,cfg)
    elif binding=="sampler":T.emit(c,state,apis,cfg)
    c.emit(b"\xbe"+u32(2))
    if binding and binding not in ("render","sampler"):
        offset,quarantine=(G.QUARANTINE,1) if binding in ("draw","pixels","normalized","normalized_pixels") else (S.STATUS,S.QUARANTINE) if binding=="state" else (B.ROUND,4)
        c.emit(b"\x83\x3d"+a(offset)+bytes([quarantine]));c.jump(b"\x0f\x84","commit")
    c.jump(b"\xe9","cleanup")
    # A failure with nonzero output is ambiguous; do not release an
    # untrusted handle or dereference it. Record only the anomaly.
    c.label("tex_failed");load(TEX);c.emit(b"\x85\xc0");c.jump(b"\x0f\x84","tex_hr")
    put(FAULT,1)
    fail("tex_hr",3);fail("tex_null",4);fail("view_null",5)
    if depth is not None:
        c.label("depth_failed");load(DEPTH_PTR);c.emit(b"\x85\xc0");c.jump(b"\x0f\x84","depth_hr")
        put(FAULT,1);fail("depth_hr",6);fail("depth_null",7)
    c.label("alias");put(FAULT,1);c.emit(b"\xbe"+u32(8));c.jump(b"\xe9","cleanup")
    c.label("cleanup")
    for bit,k,ref in ((4,DEPTH_PTR,REF_DEPTH),(2,VIEW,REF_VIEW),(1,TEX,REF_TEX)):
        if bit==4 and depth is None:continue
        c.emit(b"\xf7\x05"+a(OWNED)+u32(bit));c.jump(b"\x0f\x84","skip"+str(bit))
        pushmem(k);call("release");store(ref)
        c.emit(b"\x83\x0d"+a(RELEASED)+bytes([bit]))
        c.label("skip"+str(bit))
    c.label("commit")
    for k in (TEX,VIEW,DEPTH_PTR):put(k,0)
    c.emit(b"\x89\x35"+a(STATUS)+b"\x0f\xae\x0c\x24\x89\xec")
    c.label("done");c.emit(b"\x61\x9d\xe9"+_rel32(cave+len(c.data)+2,target))
    return c.finish()

def summarize(raw,cfg,*,binding=False):
    if len(raw)!=storage_size(binding):raise PatchError("Incomplete scene allocation observation")
    status,th,dh,t,v,d,owned,released,rd,rv,rt,fault=struct.unpack_from("<12I",raw)
    stage=struct.unpack_from("<I",raw,T.STATUS if binding=="sampler" else R.STATUS if binding=="render" else S.STATUS if binding=="state" else B.ROUND)[0] if binding else 0
    quarantined=bool(struct.unpack_from("<I",raw,G.QUARANTINE)[0]) if binding in ("draw","pixels","normalized","normalized_pixels") else binding not in (False,"render","sampler") and stage==(S.QUARANTINE if binding=="state" else 4)
    if status in (0,1):return {"status":"not_reached" if status==0 else "in_progress","complete":False}
    expected=7 if cfg["depth_format"] is not None else 3
    if (status not in RESULTS or t or v or d or (released!=0 if quarantined else owned!=released) or owned not in (0,1,3,7) or owned&~expected
        or (binding and ((status==2)!=(stage in (range(1,9) if binding=="state" else (1,2,3,4,5,6) if binding in ("render","sampler") else (1,2,3,4)))))
        or fault not in (0,1) or (status==2 and (owned!=expected or fault))
        or (status==3 and (owned or not th&0x80000000)) or (status==4 and owned)
        or (status==5 and owned!=1) or (status in (6,7) and (expected!=7 or owned!=3))
        or (status==6 and not dh&0x80000000) or (status==8 and not fault)
        or any(n and not owned&bit for bit,n in ((4,rd),(2,rv),(1,rt)))):
        raise PatchError("Invalid scene allocation observation")
    result={"status":RESULTS[status],"complete":True,"texture_hresult":th,
            "depth_hresult":dh if expected==7 and owned>=3 and status in (2,6,7,8) else None,
            "release_calls_returned":released.bit_count(),"ambiguous_output":bool(fault),
            "nominal_requested_pixel_bytes":cfg["nominal_pixel_bytes"],
            "actual_physical_bytes_verified":False,"render_target_changed":False,
            "hd_output_verified":False,"resource_reclamation_verified":False}
    if binding=="sampler":
        result=T.summarize(raw,result)
    elif binding=="render":
        result=R.summarize(raw,result)
    elif binding in ("draw","pixels","normalized","normalized_pixels"):
        result=G.summarize(raw,result,cfg,pixels=binding in ("pixels","normalized_pixels"),normalized=binding in ("normalized","normalized_pixels"))
        if quarantined:result["status"]="offscreen_composite_quarantined"
    elif binding=="state":
        result=S.summarize(raw,result,cfg)
        if quarantined:result["status"]="stateblock_restore_mismatch"
    elif binding:
        result=B.summarize(raw,result,cfg)
        if quarantined:result["status"]="restore_readback_mismatch"
    return result

def recipes(x,res,cave,state,*,reviewed=False,binding=False):
    if reviewed is not True:raise PatchError("Explicit presentation context and allocation API review required")
    cfg,call,target,apis,argc=targets(x,res,binding=binding)
    payload=blob(cave,target,state,apis,cfg,argc,binding=binding)
    size=storage_size(binding)
    for va,n,execute in ((cave,len(payload),True),(state,size,False)):
        sec=x.section_of_va(va)
        if not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable) or va+n>sec.vaddr+min(sec.vsize,sec.raw_size):
            raise PatchError("Require separate preloaded code and writable storage")
    if any(cave<=a<cave+len(payload) or state<=a<state+size for a in apis.values()):
        raise PatchError("Payload overlaps borrowed API")
    if any(call<a<call+5 for a in set(res.xrefs)|set(getattr(res,"branch_destinations",()))):
        raise PatchError("Interior of presentation CALL is referenced")
    if binding in ("render","sampler","normalized","normalized_pixels") and any(a<b+m and b<a+n for a,n in (R if binding=="render" else T if binding=="sampler" else N).protected(cfg) for b,m in ((cave,len(payload)),(state,size),(call,5))):
        raise PatchError("Probe overlaps render-state cache or dirty bookkeeping")
    recs=hook_recipes(x,res,call,cave,payload,"sd-scene-normalized-pixels" if binding=="normalized_pixels" else "sd-scene-normalized" if binding=="normalized" else "sd-scene-sampler" if binding=="sampler" else "sd-scene-render" if binding=="render" else "sd-scene-pixels" if binding=="pixels" else "sd-scene-draw" if binding=="draw" else "sd-scene-state" if binding=="state" else "sd-scene-binding" if binding else "sd-scene-allocation",(state,bytes(size)))
    return recs,{"configuration":cfg,"call_va":call,"original_target":target,"code_va":cave,
                 "state_va":state,"apis":apis,"presentation_argc":argc,"code_bytes":len(payload)}

def feasibility(x,res):
    """Non-writing, per-XBE stage readiness; no review or hardware claim."""
    stages={}
    for name,binding in (("allocation",False),("binding_restore",True),("state_restore","state"),("offscreen_draw","draw"),("pixel_readback","pixels"),("deferred_render_state","render"),("deferred_sampler_state","sampler"),("normalized_offscreen_draw","normalized"),("normalized_pixel_readback","normalized_pixels")):
        try:
            cfg,call,target,apis,argc=targets(x,res,binding=binding)
            code_bytes=len(blob(call,target,call&~3,apis,cfg,argc,binding=binding))
            from .xploder_adapter import shared_plan
            budget=shared_plan([("scene-code","code",code_bytes),("scene-state","data",storage_size(binding))])
            stages[name]={"eligible_for_review":True,"source_dimensions":cfg["dimensions"],
                          "nominal_scene_pixel_bytes":cfg["nominal_pixel_bytes"],
                          "code_bytes":code_bytes,"data_bytes":storage_size(binding),
                          "shared_workspace_fits":budget["capacity_bytes"]==32768}
        except (PatchError,ValueError,AttributeError,TypeError,KeyError,RuntimeError) as exc:
            stages[name]={"eligible_for_review":False,"reason":str(exc)[:240]}
    geometry=[]
    try:
        cfg=configuration(x,res)
        from .direct_composite_geometry import hypotheses
        geometry=hypotheses(cfg["dimensions"],cfg["color_format"])
    except (PatchError,ValueError,AttributeError,TypeError,KeyError):pass
    from .sampler_state_contract import inventory as sampler_inventory
    sampler={}
    try:sampler=sampler_inventory(x,res)
    except (PatchError,ValueError,AttributeError,TypeError,KeyError,RuntimeError):pass
    from .pipeline_state_inventory import inventory as pipeline_inventory
    pipeline={}
    try:pipeline=pipeline_inventory(x,res)
    except (PatchError,ValueError,AttributeError,TypeError,KeyError,RuntimeError):pass
    return {"schema":"xbetune-direct-scene-feasibility-v1","stages":stages,
            "original_pipeline_state":pipeline,
            "sampler_contract":sampler,
            "composite_geometry_hypotheses":geometry,"aspect_resolved":False,
            "review_required":True,"guest_verified":False,"hd_output_implemented":False,
            "normal_native_conversion_blocked":False}

class PlacementUnavailable(PatchError):pass

def select(x,res,*,reviewed=False,binding=False):
    if reviewed is not True:raise PatchError("Explicit presentation context review required")
    cfg,call,target,apis,argc=targets(x,res,binding=binding)
    n=len(blob(call,target,call&~3,apis,cfg,argc,binding=binding));idx=PlacementIndex(res)
    for cave in idx.find(n,executable=True,limit=12):
        for state in idx.find(storage_size(binding),writable=True,exclude=[(cave,cave+n)],limit=12):
            try:return recipes(x,res,cave,state,reviewed=reviewed,binding=binding)
            except (PatchError,ValueError):continue
    raise PlacementUnavailable("No validated disjoint preloaded placement")


def validate(x,d):
    cfg=d["scene_configuration"];apis=d["scene_apis"];target=d["scene_target"]
    call,cave,state=d["call"],d["cave"],d["storage"]
    dims=tuple(cfg["dimensions"]);color=cfg["color_format"];depth=cfg["depth_format"]
    if (dims not in SD or color not in COLOR_MAP.values() or depth not in (None,*DEPTH_MAP.values())
        or cfg["nominal_pixel_bytes"]!=dims[0]*dims[1]*(COLOR[color]+(DEPTH[depth] if depth else 0))):
        raise PatchError("Invalid scene allocation configuration")
    addresses=[call,cave,state,target,*apis.values()]
    if any(type(v)!=int or not 0x10000<=v<0x80000000 for v in addresses) or len(set(addresses))!=len(addresses):
        raise PatchError("Invalid scene allocation addresses")
    binding="normalized_pixels" if d["mode"]=="direct_scene_normalized_pixels" else "normalized" if d["mode"]=="direct_scene_normalized" else "sampler" if d["mode"]=="direct_scene_sampler" else "render" if d["mode"]=="direct_scene_render" else "pixels" if d["mode"]=="direct_scene_pixels" else "draw" if d["mode"]=="direct_scene_draw" else "state" if d["mode"]=="direct_scene_state" else d["mode"]=="direct_scene_binding";size=storage_size(binding)
    if binding in ("render","normalized","normalized_pixels") and R.contract(x,apis["render_deferred"])!=cfg.get("render_contract"):
        raise PatchError("Deferred state contract differs from candidate bytes")
    if binding in ("sampler","normalized","normalized_pixels") and T.contract(x,apis["sampler_deferred"],len(bytes.fromhex(cfg["sampler_contract"]["body"])))!=cfg["sampler_contract"]:
        raise PatchError("Sampler state contract differs from candidate bytes")
    stub=blob(cave,target,state,apis,cfg,d["scene_presentation_argc"],binding=binding);hook=b"\xe8"+_rel32(call,cave)
    spans=[(call,5,True),(cave,len(stub),True),(state,size,False),(target,1,True)]+[(v,1,True) for v in apis.values()]
    for i,(va,n,execute) in enumerate(spans):
        sec=x.section_of_va(va)
        if (not sec or not sec.flags&2 or sec.executable!=execute or (not execute and not sec.writable)
            or va+n>sec.vaddr+min(sec.vsize,sec.raw_size)
            or any(va<b+m and b<va+n for b,m,_ in spans[:i])):
            raise PatchError("Invalid scene allocation spans")
    if binding in ("render","sampler","normalized","normalized_pixels") and any(a<b+m and b<a+n for a,n in (R if binding=="render" else T if binding=="sampler" else N).protected(cfg) for b,m,_ in spans):
        raise PatchError("Probe overlaps render-state cache or dirty bookkeeping")
    if x.read_va(call,5)!=hook or x.read_va(cave,len(stub))!=stub or x.read_va(state,size)!=bytes(size):
        raise PatchError("Scene allocation probe code or storage differs")
    return hook,stub

def capture(read,state,cfg,*,binding=False,excluded=()):
    size=storage_size(binding);raw=read(state,size)
    if raw!=read(state,size):raise PatchError("Scene allocation state changed during capture")
    result=summarize(raw,cfg,binding=binding)
    if binding in ("pixels","normalized_pixels") and result.get("complete") and result.get("private_destination_retained"):
        reads=[]
        def record(va,n):
            data=read(va,n);reads.append((va,data));return data
        first=P.sample(raw[:P.SIZE],cfg,record,excluded=excluded)
        before=tuple(reads);reads.clear()
        second=P.sample(raw[:P.SIZE],cfg,record,excluded=excluded)
        if first!=second or before!=tuple(reads) or raw!=read(state,size):raise PatchError("Pixel observation changed during capture")
        result.update(first)
    return result

def prepare(path,out,*,reviewed=False,helper=None,binding=False,stopped=lambda:False):
    if reviewed is not True:raise PatchError("Explicit review of a separate scene diagnostic test required")
    import json,shutil
    from pathlib import Path
    from .analysis import Analyzer
    from .xbe import Xbe
    from . import patch_config as C
    from .stage_probe import descriptor
    src=Path(path);out=Path(out)
    if src.is_symlink() or not src.is_file() or src.stat().st_size>256*1024*1024 or out.exists() or src.parent.resolve() in out.resolve().parents:
        raise PatchError("Choose a new output folder outside the original game directory")
    x=Xbe.load(str(src));res=Analyzer(x,learn=False,cancel=stopped).run()
    workspace_journal=None;workspace_layout=None;parent=x
    try:recs,info=select(x,res,reviewed=True,binding=binding)
    except PlacementUnavailable:
        if not helper:raise
        # Only a placement failure permits the structural fallback. Missing
        # or ambiguous graphics APIs never trigger executable expansion.
        from . import xploder_adapter as X
        cfg,call,target,apis,argc=targets(x,res,binding=binding)
        n=len(blob(call,target,call&~3,apis,cfg,argc,binding=binding))
        raw,workspace_layout,workspace_journal=X.shared_workspace(src,[("scene-code","code",n),("scene-state","data",storage_size(binding))],helper,stopped=stopped)
        if X.restore(raw,workspace_journal)!=bytes(x.data):raise PatchError("Workspace rollback differs")
        parent=Xbe(raw);expanded=Analyzer(parent,learn=False,cancel=stopped).run()
        if targets(parent,expanded,binding=binding)!=(cfg,call,target,apis,argc):raise PatchError("Expanded graphics API identities differ")
        placements={v["name"]:v["va"] for v in workspace_layout["layout"]["components"]}
        recs,info=recipes(parent,expanded,placements["scene-code"],placements["scene-state"],reviewed=True,binding=binding)
    trial=checked_session(parent,recs)
    if stopped() or Xbe.load(str(src)).sha256()!=x.sha256():raise PatchError("Cancelled or source changed")
    out.mkdir()
    try:
        exe=out/src.name;exe.write_bytes(trial.xbe.data)
        d=descriptor(x,trial.xbe,exe.name,info["call_va"],info["code_va"],info["state_va"],stage_mode(binding),
                     pair_info={"scene_configuration":info["configuration"],"scene_apis":info["apis"],"scene_target":info["original_target"],"scene_presentation_argc":info["presentation_argc"]})
        meta={"source_sha256":x.sha256(),"patched_sha256":trial.xbe.sha256(),"stage":stage_mode(binding).replace("_","-"),
              "patch_ids":[r.id for r in recs],"target_resolution":[]}
        row={"path":exe.name,"source_sha256":meta["source_sha256"],"patched_sha256":meta["patched_sha256"],
             "status":"patched","configuration":C.binding(exe.name,meta)}
        cfg=C.write(out,[row],src.parent)
        C.verify(out,cfg,[row]);d["static_configuration"]=cfg
        (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(d,indent=2),encoding="utf-8")
        (out/(exe.name+".xbetune-patch.json")).write_text(json.dumps(trial.journal(),indent=2),encoding="utf-8")
        if workspace_journal is not None:
            (out/(exe.name+".xbetune-workspace.json")).write_text(json.dumps(workspace_journal,indent=2),encoding="utf-8")
            d["shared_workspace"]=workspace_layout
            d["rollback_order"]=[".xbetune-patch.json",".xbetune-workspace.json"]
            (out/(exe.name+".xbetune-probe.json")).write_text(json.dumps(d,indent=2),encoding="utf-8")
        if Xbe.load(str(exe)).sha256()!=d["patched_sha256"]:raise PatchError("Candidate readback differs")
    except Exception:
        shutil.rmtree(out);raise
    return d

def main():
    import argparse,json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("xbe");p.add_argument("out")
    p.add_argument("--reviewed",action="store_true");p.add_argument("--xploder");stage=p.add_mutually_exclusive_group();stage.add_argument("--binding",action="store_true");stage.add_argument("--state-test",action="store_true");stage.add_argument("--draw-test",action="store_true");stage.add_argument("--pixel-test",action="store_true");stage.add_argument("--render-state-test",action="store_true");stage.add_argument("--sampler-state-test",action="store_true");stage.add_argument("--normalized-draw-test",action="store_true");stage.add_argument("--normalized-pixel-test",action="store_true");a=p.parse_args()
    print(json.dumps(prepare(a.xbe,a.out,reviewed=a.reviewed,helper=a.xploder,binding="normalized_pixels" if a.normalized_pixel_test else "normalized" if a.normalized_draw_test else "sampler" if a.sampler_state_test else "render" if a.render_state_test else "pixels" if a.pixel_test else "draw" if a.draw_test else "state" if a.state_test else a.binding),indent=2))
if __name__=="__main__":main()

"""Positive graphics hazard inventory and quality policy. Never grants write authority."""
from collections import Counter

STRATEGY_ORDER=("native_720p","adaptive","hybrid","scaled")
LIMIT=4096
MAX_VISITED_CALLS=131072
GROUPS={
    "fast_shader_constants":("D3DDevice_SetVertexShaderConstantFast","D3DDevice_SetVertexShaderConstant1Fast","D3DDevice_SetVertexShaderConstant4Fast","D3DDevice_SetVertexShaderConstantNotInlineFast"),
    "shader_mode":("D3DDevice_SetShaderConstantMode",),
    "recorded_commands":("D3DDevice_BeginPushBuffer","D3DDevice_EndPushBuffer","D3DDevice_RunPushBuffer","D3DPushBuffer_","D3DFixup_","D3DDevice_BeginStateBlock","D3DDevice_EndStateBlock"),
    "copy_state":("D3DDevice_SetCopyRectsState",),
    "copy":("D3DDevice_CopyRects",),
    "fast_target":("D3DDevice_SetRenderTargetFast",),
    "target_binding":("D3DDevice_SetRenderTarget",),
    "depth_access":("D3DDevice_GetDepthStencilSurface","D3DDevice_GetDepthStencilSurface2","D3DDevice_CreateDepthStencilSurface"),
    "lifecycle":("Direct3D_CreateDevice","D3DDevice_Reset","D3DDevice_Release","XLaunchNewImage"),
    "resource_lifetime":("D3DResource_AddRef","D3DResource_Release","D3DResource_IsBusy","D3DResource_BlockUntilNotBusy"),
    "display_persistence":("D3DDevice_PersistDisplay","D3DDevice_GetPersistedSurface"),
    "gpu_sync":("D3DDevice_BlockUntilIdle","D3DDevice_BlockOnFence","D3DDevice_InsertFence"),
    "visibility_query":("D3DDevice_BeginVisibilityTest","D3DDevice_EndVisibilityTest","D3DDevice_GetVisibilityTestResult"),
    "tile":("D3DDevice_SetTile",),
    "scaling":("D3DDevice_SetBackBufferScale","D3DDevice_SetRenderTargetScale"),
}
def groups(name):
    return tuple(k for k,names in GROUPS.items() if any(
        name==n or (n.endswith("_") and name.startswith(n)) for n in names))

def inventory(res):
    counts=Counter(dict.fromkeys(GROUPS,0));seen=set();truncated=False;visited=0
    def add(va,name):
        nonlocal truncated
        if type(va)!=int or not isinstance(name,str):return
        tags=groups(name)
        if not tags:return
        key=(va,name)
        if key in seen:return
        if len(seen)>=LIMIT:
            truncated=True;return
        seen.add(key);counts.update(tags)
    for f in getattr(res,"findings",()):
        if f.category=="d3d_callsite":add(getattr(f,"va",None),f.data.get("callee"))
        if truncated:break
    if not truncated:
        symbols=getattr(res,"symbols",{})
        for fn in getattr(res,"funcs",{}).values():
            for va,target in fn.calls:
                visited+=1
                if visited>MAX_VISITED_CALLS:
                    truncated=True;break
                sy=symbols.get(target)
                if sy:add(va,getattr(sy,"base",None))
                if truncated:break
            if truncated:break
    return {"schema":"xbetune-graphics-contracts-v1","counts":dict(counts),
            "named_sites":len(seen),"truncated":truncated,
            "effective_state_verified":False,"resource_lifetime_verified":False,
            "injection_authorized":False,
            "interpretation":"Positive named leads only; absent calls, inline writes and active paths remain unresolved."}

def warnings(report):
    c=report["counts"];out=[]
    for keys,code,msg in (
        (("fast_shader_constants","shader_mode","recorded_commands"),"effective_gpu_state","Fast shader or recorded-state/command leads exist; getter restoration and resource rewrites may miss effective GPU state."),
        (("copy_state","copy"),"copy_contract","Copies need verified copy state, geometry, layout and lifetime; matching descriptors are insufficient."),
        (("fast_target","target_binding","depth_access"),"target_lifetime","Target/depth changes require paired dimensions, viewport behavior and ownership review."),
        (("display_persistence",),"transition_memory","Display persistence may add temporary image storage; budget reset/launch transitions."),
        (("visibility_query",),"pixel_coverage","Visibility-query consumers may depend on pixel area; investigate LOD and query ownership."),
    ):
        if any(c[k] for k in keys):out.append((code,msg))
    return out

def strategy_policy():
    return {"priority":list(STRATEGY_ORDER),"scaled_opt_in":True,
            "existing_hd_required":False,"native_raster_verified":False,
            "classification":"unverified",
            "native_requires":"Observed original primary game geometry rasterized at target; output and UI reported independently."}


def drawing_blockers(report,*,copy=False):
    """Reject positive unresolved hazards for current getter-based probes.

    Empty output is not restoration or injection authorization. Existing
    narrow ABI and runtime guards remain mandatory.
    """
    c=report["counts"];out=[]
    if report["truncated"]:out.append("Graphics contract inventory truncated")
    if c["fast_shader_constants"] or c["shader_mode"]:out.append("Effective shader constant restoration unresolved")
    if c["recorded_commands"]:out.append("Recorded command/state restoration unresolved")
    if copy and c["copy_state"]:out.append("Non-default copy state may affect captured pixels")
    return out

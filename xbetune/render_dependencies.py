"""Bounded positive rendering dependency leads, never proof of feature absence.

Use named API call-site observations from the analyzer's stdcall tracing.
Unknown arguments, unrecognized libraries, inline GPU commands and alternate
mode branches remain unresolved. No executable offsets or values are shared.
"""
from collections import Counter

LIMIT=4096
KEYS=("stencil_enable","stencil_clear","stencil_state","blend_state","alpha_sampling",
      "explicit_depth","explicit_render_target","render_target_binding","surface_copy",
      "surface_lock","backbuffer_access","higher_backbuffer_index","unknown_backbuffer_index",
      "runtime_aa","tile_setup","render_scaling")

def inventory(res):
    counts=Counter({k:0 for k in KEYS})
    seen=set();truncated=False;highest=None
    for f in getattr(res,"findings",()):
        if f.category!="d3d_callsite":continue
        d=f.data;name=d.get("callee");args=d.get("args")
        if not isinstance(name,str):continue
        if not isinstance(args,dict):args={}
        key=(getattr(f,"va",None),name)
        if key in seen:continue
        if len(seen)>=LIMIT:truncated=True;break
        seen.add(key)
        value=args.get("Value")
        if name=="D3DDevice_SetRenderState_StencilEnable":
            if type(value)==int and value!=0:counts["stencil_enable"]+=1
            else:counts["stencil_state"]+=1
        elif name.startswith("D3DDevice_SetRenderState_Stencil"):
            counts["stencil_state"]+=1
        elif name=="D3DDevice_Clear":
            flags=args.get("Flags")
            if type(flags)==int and flags&2:counts["stencil_clear"]+=1
        elif name in ("D3DDevice_SetRenderState_SrcBlend","D3DDevice_SetRenderState_DestBlend","D3DDevice_SetRenderState_LogicOp"):
            counts["blend_state"]+=1
        elif name=="D3DDevice_SetRenderState_SampleAlpha":counts["alpha_sampling"]+=1
        elif name.startswith(("D3DDevice_CreateDepthStencilSurface","D3DDevice_GetDepthStencilSurface")):counts["explicit_depth"]+=1
        elif name.startswith("D3DDevice_CreateRenderTarget"):counts["explicit_render_target"]+=1
        elif name in ("D3DDevice_SetRenderTarget","D3DDevice_SetRenderTargetFast"):counts["render_target_binding"]+=1
        elif name=="D3DDevice_CopyRects":counts["surface_copy"]+=1
        elif name.startswith("D3DSurface_LockRect"):counts["surface_lock"]+=1
        elif name in ("D3DDevice_GetBackBuffer","D3DDevice_GetBackBuffer2"):
            counts["backbuffer_access"]+=1
            index=args.get("BackBuffer")
            if type(index)==int and 0<=index<=2:
                highest=index if highest is None else max(index,highest)
                if index>0:counts["higher_backbuffer_index"]+=1
            else:counts["unknown_backbuffer_index"]+=1
        elif name.startswith("D3DDevice_SetRenderState_MultiSample"):counts["runtime_aa"]+=1
        elif name=="D3DDevice_SetTile":counts["tile_setup"]+=1
        elif name in ("D3DDevice_SetBackBufferScale","D3DDevice_SetRenderTargetScale"):counts["render_scaling"]+=1
    return {"counts":dict(counts),"truncated":truncated,"named_calls_examined":len(seen),
            "highest_observed_backbuffer_index":highest}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    n=v.get("named_calls_examined");c=v.get("counts");highest=v.get("highest_observed_backbuffer_index")
    if type(n)!=int or not 0<=n<=LIMIT or not isinstance(c,dict):return None
    if any(type(c.get(k))!=int or not 0<=c[k]<=n for k in KEYS):return None
    if highest is not None and (type(highest)!=int or not 0<=highest<=2):return None
    if c["higher_backbuffer_index"]+c["unknown_backbuffer_index"]>c["backbuffer_access"]:return None
    if (highest in (1,2))!=bool(c["higher_backbuffer_index"]):return None
    if (highest is not None)!=(c["backbuffer_access"]>c["unknown_backbuffer_index"]):return None
    if sum(c[k] for k in KEYS if k not in ("higher_backbuffer_index","unknown_backbuffer_index"))>n:return None
    return {"counts":{k:c[k] for k in KEYS},"truncated":v["truncated"],
            "named_calls_examined":n,"highest_observed_backbuffer_index":highest}

def compatibility(before,after,observations):
    """Game-wide leads: do not assume a caller runs in the patched branch."""
    c=observations["counts"];out=[]
    changed={k for k in before.keys()&after.keys() if before[k]!=after[k]}
    def add(code,message):out.append((code,message))
    if "BackBufferCount" in changed and after["BackBufferCount"]<before["BackBufferCount"]:
        index=observations["highest_observed_backbuffer_index"]
        if index is not None and index>=max(1,after["BackBufferCount"]):
            add("observed_buffer_index","A recognized backbuffer accessor requests an index outside the proposed buffer count; resolve mode and caller dependencies.")
        if c["unknown_backbuffer_index"]:
            add("dynamic_buffer_index","A recognized backbuffer accessor has an unresolved index; reduced buffer count may break it.")
    if changed&{"AutoDepthStencilFormat","EnableAutoDepthStencil"} and any(c[k] for k in ("stencil_enable","stencil_clear","stencil_state","explicit_depth")):
        add("observed_depth_consumers","Recognized stencil or explicit depth-surface consumers exist; preserve depth semantics until their active branches are established.")
    if "BackBufferFormat" in changed and (c["blend_state"] or c["alpha_sampling"]):
        add("observed_alpha_consumers","Recognized blend or alpha sampling state calls exist; destination-alpha dependencies are not resolved.")
    if "MultiSampleType" in changed and c["runtime_aa"]:
        add("observed_runtime_aa","Recognized runtime multisampling state changes may override or conflict with presentation settings.")
    if changed&{"width","height","BackBufferFormat","AutoDepthStencilFormat","MultiSampleType"}:
        if any(c[k] for k in ("explicit_depth","explicit_render_target","render_target_binding")):
            add("observed_surface_binding","Recognized explicit render/depth surface operations exist; verify dimensions, formats and sample layout of paired surfaces.")
        if c["surface_copy"] or c["surface_lock"]:
            add("observed_copy_lock","Recognized surface copy or lock operations exist; check pitch, pixel layout and CPU access.")
        if c["tile_setup"]:add("observed_tiles","Recognized tile setup calls exist; check tile pitch, allocation size and compression constraints.")
        if c["render_scaling"]:add("observed_scaling","Recognized render/backbuffer scaling calls exist; output resolution does not establish native scene resolution.")
    return out

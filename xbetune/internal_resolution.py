"""Read-only internal render-size feasibility leads.

Separate creation arguments are not proof of separate ownership or a
working upscale/composite path. No runtime resolution switching, patch
recipes or estimates of available physical memory are produced here.
"""
from collections import Counter
from .research_patch import _checked_immediate
from .surface_layout import align,targets_for

LIMIT=256
SCALES=((1152,648),(1024,576),(960,540))
COUNTS=("linked_display","linked_viewport","render_target","depth_surface","other_texture",
        "separate_target_arguments","linear_layout","unambiguous_scale_layout",
        "same_caller_output","copy_or_draw_lead")
DISPLAY_NAMES=("D3DDevice_CreateDevice","Direct3D_CreateDevice","D3DDevice_Reset","Direct3D8_CreateDevice")
SURFACE_NAMES={"D3DDevice_CreateRenderTarget":"render_target","D3DDevice_CreateDepthStencilSurface":"depth_surface"}
DRAW_NAMES={"D3DDevice_CopyRects","D3DDevice_StretchRect","D3DDevice_DrawPrimitive","D3DDevice_DrawIndexedPrimitive"}

def dimensions(f):
    w,h=f.data.get("width"),f.data.get("height")
    if type(w)!=int or type(h)!=int or not 1<=w<=4096 or not 1<=h<=4096:return None
    return w,h

def pair(x,f):
    sites=f.data.get("sites",())
    if not isinstance(sites,(list,tuple)):return None
    ws=[s for s in sites if s.get("role")=="width"];hs=[s for s in sites if s.get("role")=="height"]
    if len(ws)!=1 or len(hs)!=1 or dimensions(f)!=(ws[0].get("imm"),hs[0].get("imm")):return None
    out=[]
    for s in (ws[0],hs[0]):
        if not _checked_immediate(x,s):return None
        va=s["imm_va"];sec=x.section_of_va(va)
        if not sec or not sec.executable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size):return None
        out.append((va,va+4))
    if overlaps(out[:1],out[1:]):return None
    return tuple(out)

def overlaps(a,b):return any(x<v and u<y for x,y in a for u,v in b)

def scan(x,res,ram_mb=64,*,include_provenance=True):
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():raise ValueError("Analysis does not match executable")
    if ram_mb not in (64,128,256):raise ValueError("Unsupported RAM profile")
    counts=Counter({k:0 for k in COUNTS});rows=[];truncated=False
    displays=[];viewports=[];surfaces=[]
    # A bounded finding set cannot establish complete runtime ownership.
    findings=[f for f in res.findings if f.category in ("resolution_setup","viewport_setup","render_target")]
    if len(findings)>LIMIT:truncated=True
    for f in findings[:LIMIT]:
        dims=dimensions(f)
        if dims is None:continue
        sites=pair(x,f)
        if f.category=="resolution_setup" and f.data.get("linked"):
            counts["linked_display"]+=1;displays.append((f,dims,sites))
        elif f.category=="viewport_setup" and f.data.get("linked"):
            counts["linked_viewport"]+=1;viewports.append((f,dims,sites))
        elif f.category=="render_target":
            role=SURFACE_NAMES.get(f.data.get("callee"),"other_texture")
            counts[role]+=1;surfaces.append((f,dims,sites,role))
    display_dims=sorted({dims for _,dims,_ in displays})
    # Missing/incomplete output sites are blockers, not evidence of isolation.
    display_sites=[p for _,_,sites in displays if sites for p in sites]
    output_complete=bool(displays) and not truncated and all(sites for _,_,sites in displays)
    for f,dims,sites,role in surfaces:
        if role not in ("render_target","depth_surface"):continue
        separate=bool(output_complete and sites and not overlaps(sites,display_sites))
        if separate:counts["separate_target_arguments"]+=1
        same=any(g.func_va==f.func_va for g,_,_ in displays)
        if same:counts["same_caller_output"]+=1
        # Nearby named draw/copy calls are just leads: no resource handle
        # dataflow, scaling capability, or viewport ownership is proven.
        caller=res.funcs.get(f.func_va)
        compositors=[]
        for va,target in getattr(caller,"calls",()):
            if va<=f.va:continue
            callee=res.funcs.get(target);name=getattr(callee,"name",None)
            if name in DRAW_NAMES:compositors.append(name)
        if compositors:counts["copy_or_draw_lead"]+=1
        blockers=["Surface ownership and presentation/composite dataflow not established.",
                  "Matching viewport, depth, pitch, sampling and resource lifetime must be verified."]
        if not separate:blockers.append("Separate complete immediate sites not established.")
        if dims!=(1280,720) or display_dims!=[(1280,720)]:blockers.append("A unique 720p dimension set is not established.")
        rows.append({"role":role,"dimensions":dims,"call_va":f.va,"function_va":f.func_va,
                     "separate_argument_sites":separate,"same_caller_as_output":same,
                     "nearby_copy_draw_symbols":sorted(set(compositors)),"blockers":blockers})
    layouts=getattr(res,"surface_layouts",())
    if len(layouts)>LIMIT:truncated=True
    for fn,stores,bpp,alignments,end in layouts[:LIMIT]:
        counts["linear_layout"]+=1
        if len(stores)!=4 or tuple(v.value for v in stores[:2])!=(1280,720) or bpp not in (2,4) or not alignments or not all(_checked_immediate(x,v.site) for v in stores):continue
        w,h,pitch,old_bytes=(v.value for v in stores)
        if old_bytes!=pitch*h or any(align(w*bpp,a)!=pitch for a in alignments):continue
        proposals=[]
        for target in SCALES:
            vals=targets_for(stores,bpp,alignments,target,ram_mb)
            if vals is None:continue
            new_pitch=align(target[0]*bpp,alignments[0])
            new_bytes=new_pitch*target[1]
            if new_bytes>=old_bytes:continue
            proposals.append({"dimensions":target,"row_pitch_bytes":new_pitch,"descriptor_bytes":new_bytes,
                              "nominal_descriptor_delta_bytes":old_bytes-new_bytes})
        if proposals:counts["unambiguous_scale_layout"]+=1
        rows.append({"role":"linear_layout","function_va":fn,"dimensions":(w,h),"descriptor_bytes":old_bytes,
                     "proposals":proposals,"blockers":["Linear descriptor not linked to a specific display or offscreen resource.",
                                                      "Nominal descriptor delta is not observed free RAM or a safe allocation reduction."]})
    from .surface_provenance import scan as scan_flow
    provenance=scan_flow(x,res) if include_provenance else None
    from .scale_paths import scan as scan_scaling
    scaling=scan_scaling(x,res) if include_provenance else None
    from .static_surface_dependencies import scan as scan_ownership
    ownership=scan_ownership(x,res) if include_provenance else None
    from .texture_composite_paths import scan as scan_texture_composite
    composite=scan_texture_composite(x,res) if include_provenance else None
    from .output_strategies import inventory as output_inventory
    strategies=output_inventory(x,res) if include_provenance else None
    return {"output_strategies":strategies,"texture_composite_paths":composite,"static_surface_dependencies":ownership,"scaling_paths":scaling,"surface_provenance":provenance,"counts":dict(counts),"truncated":truncated,"display_dimensions":display_dims,
            "rows":rows,"scale_options":[{"dimensions":v,"pixel_fraction":v[0]*v[1]/(1280*720)} for v in SCALES],
            "interpretation":"Static feasibility only. No independently scalable internal surface or working upscale path is proven."}

def summary(x,res,ram_mb=64):
    result=scan(x,res,ram_mb,include_provenance=False)
    return {"counts":result["counts"],"truncated":result["truncated"]}

def clean(v):
    if not isinstance(v,dict) or type(v.get("truncated"))!=bool:return None
    c=v.get("counts")
    if not isinstance(c,dict) or any(type(c.get(k))!=int or not 0<=c[k]<=LIMIT for k in COUNTS):return None
    surface=c["render_target"]+c["depth_surface"]
    if sum(c[k] for k in ("linked_display","linked_viewport","render_target","depth_surface","other_texture"))>LIMIT or any(c[k]>surface for k in ("separate_target_arguments","same_caller_output","copy_or_draw_lead")) or c["unambiguous_scale_layout"]>c["linear_layout"]:return None
    if c["separate_target_arguments"] and not c["linked_display"]:return None
    return {"counts":{k:c[k] for k in COUNTS},"truncated":v["truncated"]}

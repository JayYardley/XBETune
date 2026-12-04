"""Reviewed-only 720p output / smaller linear render texture experiment.

This is deliberately not a general native resolution patch. Require a
single conditional composite path, exact checked allocation and viewport
immediates and literal texel UVs. Preserve output geometry and format.
"""
import struct
from .patch import Recipe
from .texture_composite_paths import scan,LINEAR_COLOR
from .research_patch import _checked_immediate
from .display_compatibility import COLOR

TARGET=(1280,720)
SCALES=((1152,648),(1024,576),(960,540))

def variants(x,res,*,target=TARGET,cable="component"):
    from .test_lab import Experiment,preflight
    if target!=TARGET or cable!="component" or getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return []
    refs=getattr(res,"xrefs",None)
    if not isinstance(refs,dict):return []
    result=scan(x,res)
    if result["truncated"]:return []
    leads=[r for r in result["rows"] if r["kind"]=="explicit_viewport_composite"]
    if len(leads)!=1:return []
    r=leads[0];geo=r["geometry"];iv=r["internal_viewport"];ov=r["output_viewport"]
    if (r["dimensions"]!=list(TARGET) or r["output_dimensions"]!=list(TARGET)
        or r["format"] not in LINEAR_COLOR or not geo["texel_uv_literals"] or geo["uv_extent"]!=list(TARGET)):return []
    # Both viewports must have explicit checked sites. The output viewport
    # and all output geometry are intentionally excluded from edits.
    groups=[r["creation_sites"],iv["sites"],ov["sites"]]
    sites=[s for g in groups for s in g]
    if any(s is None for s in sites):return []
    for g in groups:
        if [s["imm"] for s in g]!=list(TARGET):return []
    for s in sites:
        if not _checked_immediate(x,s):return []
        sec=x.section_of_va(s["imm_va"])
        if not sec or not sec.executable or not sec.flags&2 or s["imm_va"]+4>sec.vaddr+min(sec.vsize,sec.raw_size):return []
    addresses=sorted(s["imm_va"] for s in sites)
    if any(b<a+4 for a,b in zip(addresses,addresses[1:])):return []
    start,end=r["region_start"],r["call_va"]
    if not all(start<=s["insn_va"]<end for s in sites):return []
    # Reject decoded references outside the straight-line observation,
    # including other users of the static vertex block. Absence of a
    # reference is not proof against dynamic aliasing; hardware test required.
    vertex=geo["vertex_va"]
    related=set(r["handle_slots"])|{iv["slot"]+i*4 for i in range(6)}|{ov["slot"]+i*4 for i in range(6)}|set(range(vertex,vertex+96,4))
    for a in related:
        values=refs.get(a,())
        if len(values)>256 or any(not start<=v<=end for v in values):return []
    if not refs.get(vertex) or not all(refs.get(a) for a in r["handle_slots"]):return []
    if len(set(refs[vertex]))!=1 or not ov["call_va"]<refs[vertex][0]<r["draw_call"]:return []
    # Only one recognized rendering texture and no competing linked
    # creation/viewport path in this observation. Source output stays 720p.
    display=[f for f in getattr(res,"findings",()) if f.category=="resolution_setup" and f.data.get("linked")]
    if not display or any((f.data.get("width"),f.data.get("height"))!=TARGET for f in display):return []
    from .internal_resolution import pair,overlaps
    display_sites=[]
    for f in display:
        p=pair(x,f)
        if not p:return []
        display_sites.extend(p)
    if overlaps([(a,a+4) for a in addresses],display_sites):return []
    raw=x.read_va(vertex,96)
    if raw is None or len(raw)!=96:return []
    verts=list(struct.iter_unpack("<6f",raw))
    uv_sites=[]
    for i,v in enumerate(verts):
        if v[4]==TARGET[0]:uv_sites.append((vertex+i*24+16,0))
        if v[5]==TARGET[1]:uv_sites.append((vertex+i*24+20,1))
    if len(uv_sites)!=4:return []
    out=[]
    for w,h in SCALES:
        dims=(w,h);recipes=[];group=f"internal-composite-{w}x{h}"
        for j,s in enumerate(sites[:4]):
            axis=j%2;old=struct.pack("<I",s["imm"]);new=struct.pack("<I",dims[axis])
            if x.read_va(s["imm_va"],4)!=old:return []
            recipes.append(Recipe(f"{group}-{j}","Internal texture / viewport dimension",s["imm_va"],old,new,
                                  category="internal resolution",group=group,confidence="probable"))
        for j,(a,axis) in enumerate(uv_sites):
            old=struct.pack("<f",float(TARGET[axis]));new=struct.pack("<f",float(dims[axis]))
            if x.read_va(a,4)!=old:return []
            recipes.append(Recipe(f"{group}-uv-{j}","Coordinate matching linear texture texel extent",a,old,new,
                                  category="internal resolution",group=group,confidence="probable"))
        e=Experiment(group,f"Experimental internal {w} × {h} (720p output)",
            "Reduce one recognized linear render texture, its internal viewport and texel UVs. Preserve the 720p output viewport and quad geometry.",
            "ready",("One conditional level-zero texture composite, explicit internal and output viewports, null depth arguments and checked literal texel coordinates.",),
            ("Research experiment only: test the same scene, HUD, geometry, sampling and actual output on hardware. Dynamic aliases, projection, shader behavior and physical allocation remain unverified.",),
            tuple(recipes),"probable",("internal texture","internal viewport","composite texel UV"),TARGET,
            estimated_color_savings_bytes=(TARGET[0]*TARGET[1]-w*h)*COLOR[r["format"]])
        if not preflight(x,res,e)[0]:out.append(e)
    return out

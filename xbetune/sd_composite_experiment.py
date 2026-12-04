"""Adapt a recognized SD compositor to HD output without enlarging its scene.

No existing HD mode required. Source dimensions must be independently
recognized. For a 640x480 source preserve 4:3 framing; a full-width
variant would require separate aspect/projection evidence.
"""
import struct
from .patch import Recipe
from .internal_resolution import pair,overlaps
from .research_patch import _checked_immediate
from .texture_composite_paths import scan,LINEAR_COLOR

TARGET=(1280,720)
PREFIX="research-sd-composite-"

def candidates(x,res):
    from .test_lab import Experiment
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return []
    refs=getattr(res,"xrefs",None)
    if not isinstance(refs,dict):return []
    obs=scan(x,res)
    if obs["truncated"]:return []
    leads=[r for r in obs["rows"] if r["kind"]=="explicit_viewport_composite"]
    if len(leads)!=1:return []
    r=leads[0];source=tuple(r["output_dimensions"]);geo=r["geometry"]
    # 720x480 may be anamorphic: do not infer its intended aspect ratio.
    if source!=(640,480) or tuple(r["dimensions"])!=source or r["format"] not in LINEAR_COLOR:return []
    if not geo["texel_uv_literals"] or tuple(geo["uv_extent"])!=source:return []
    iv,ov=r["internal_viewport"],r["output_viewport"];depth=r.get("depth")
    if iv["dimensions"]!=list(source) or ov["dimensions"]!=list(source):return []
    if depth and depth["dimensions"]!=list(source):return []
    display=[f for f in getattr(res,"findings",()) if f.category=="resolution_setup" and f.data.get("linked")]
    # No mode-branch guess or unrelated display initialization edits.
    if len(display)!=1 or display[0].data.get("branch_group") is not None or (display[0].data.get("width"),display[0].data.get("height"))!=source or not pair(x,display[0]):return []
    d=display[0].data
    fields=d.get("fields",{})
    # Refuse known SD/interlaced flags rather than silently invent mode bits.
    if fields.get("Flags",0)&0x130 or any(f.category=="widescreen_path" for f in getattr(res,"findings",())):return []
    ds=[next(s for s in d["sites"] if s["role"]==role) for role in ("width","height")]
    groups=[r["creation_sites"],iv["sites"]]+([depth["creation_sites"]] if depth else [])+[ov["sites"],ds]
    sites=[s for g in groups for s in g]
    if any(s is None for s in sites):return []
    for g in groups:
        if tuple(s["imm"] for s in g)!=source:return []
    for s in sites:
        if not _checked_immediate(x,s):return []
        sec=x.section_of_va(s["imm_va"])
        if not sec or not sec.executable or not sec.flags&2 or s["imm_va"]+4>sec.vaddr+min(sec.vsize,sec.raw_size):return []
    addresses=sorted(s["imm_va"] for s in sites)
    if any(b<a+4 for a,b in zip(addresses,addresses[1:])):return []
    vertex=geo["vertex_va"];start,end=r["region_start"],r["call_va"]
    viewport_words={iv["slot"]+i*4 for i in range(6)}|{ov["slot"]+i*4 for i in range(6)}
    if viewport_words.intersection(r["handle_slots"]):return []
    related=set(r["handle_slots"])|viewport_words|set(range(vertex,vertex+96,4))
    for a in related:
        values=refs.get(a,())
        if len(values)>256 or any(not start<=v<=end for v in values):return []
    if not refs.get(vertex) or not all(refs.get(a) for a in r["handle_slots"]):return []
    if len(set(refs[vertex]))!=1 or not ov["call_va"]<refs[vertex][0]<r["draw_call"]:return []
    raw=x.read_va(vertex,96)
    if raw is None or len(raw)!=96:return []
    group=PREFIX+"640x480-to-720p"
    recipes=[]
    def add(va,old,new,label):
        if old!=new:recipes.append(Recipe(group+"-"+str(len(recipes)),label,va,old,new,category="sd composite",group=group,confidence="probable"))
    for g,label in ((ds,"HD backbuffer dimensions"),(ov["sites"],"HD output viewport")):
        for s,n in zip(g,TARGET):
            old=struct.pack("<I",s["imm"])
            if x.read_va(s["imm_va"],4)!=old:return []
            add(s["imm_va"],old,struct.pack("<I",n),label)
    # Preserve 4:3 source framing: 960x720 centered in 1280x720.
    # Leave UVs and internal allocations unchanged, retain half-pixel convention.
    offset=geo["half_pixel_offset"]
    for i,v in enumerate(struct.iter_unpack("<6f",raw)):
        for axis,new in ((0,(v[0]-offset)*1.5+160+offset),(1,(v[1]-offset)*1.5+offset)):
            add(vertex+i*24+axis*4,struct.pack("<f",v[axis]),struct.pack("<f",new),"Scale and center original 4:3 composite geometry")
    if not recipes:return []
    ids=[r.id for r in recipes]
    for r in recipes:r.depends_on=[i for i in ids if i!=r.id]
    return [Experiment(group,"720p output · preserve original 640 × 480 scene",
        "Adapt the recognized SD compositor, not the internal rendering allocations.",
        "ready",("Exact SD output, fixed linear render texture, explicit viewports and literal composite geometry.",),
        ("Experimental 720p output, NOT native HD rendering. The 4:3 picture is centered; side regions may require a clear operation. Verify actual output mode, HUD, borders, timing and memory on Xbox.",),
        tuple(recipes),"probable",("HD output","output viewport","composite geometry"),TARGET)]

def variants(x,res,*,target=TARGET,cable="component"):
    from .test_lab import preflight
    if target!=TARGET or cable!="component":return []
    return [e for e in candidates(x,res) if not preflight(x,res,e)[0]]

def preflight(x,res,e):
    if not e.key.startswith(PREFIX) and not any((r.group or "").startswith(PREFIX) or r.id.startswith(PREFIX) for r in e.recipes):return []
    def identity(r):return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    selected=sorted(identity(r) for r in e.recipes)
    if e.target!=TARGET or not any(c.key==e.key and sorted(identity(r) for r in c.recipes)==selected for c in candidates(x,res)):
        return ["SD-to-HD compositor requires its entire reconstructed coordinated group."]
    return []

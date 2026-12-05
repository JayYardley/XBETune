"""Two separate hypotheses for a recognized SD texture compositor.

Native-oriented: enlarge the original scene texture, depth, viewports and
sampling coordinates together. Output-only: keep the SD scene and center it.
Neither is measured native rendering or proof of correct camera framing.
No existing HD mode required.
"""
import struct
from .patch import Recipe
from .internal_resolution import pair,overlaps
from .research_patch import _checked_immediate
from .texture_composite_paths import scan,LINEAR_COLOR

TARGET=(1280,720)
PREFIX="research-sd-composite-"
NATIVE_PREFIX="research-native-composite-"
ENHANCED_PREFIX="research-enhanced-composite-"
HYBRID_PREFIX="research-hybrid-composite-"
ENHANCED=((1152,648),(1024,576),(960,540))

def candidates(x,res,*,native=False,ram_mb=64,scene=TARGET,hybrid=False):
    if hybrid and not native:return []
    if scene!=TARGET and (not native or scene not in ENHANCED):return []
    from .test_lab import Experiment
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return []
    refs=getattr(res,"xrefs",None)
    if not isinstance(refs,dict):return []
    obs=scan(x,res,hybrid=True) if hybrid else scan(x,res)
    if obs["truncated"]:return []
    leads=[r for r in obs["rows"] if r["kind"]==("hybrid_viewport_composite" if hybrid else "explicit_viewport_composite")]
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
    mode=None
    if native:
        from .native_mode_candidate import _fields,_unbranched,_related
        from .graphics_contracts import inventory
        from .internal_composite_experiment import LINEAR_DEPTH
        if ram_mb not in (64,128,256) or d.get("linked")!="Direct3D_CreateDevice" or not _unbranched(display[0]):return []
        if not _related(res,getattr(display[0],"func_va",None),r["function_va"]):return []
        if depth and depth["format"] not in LINEAR_DEPTH:return []
        hazards=inventory(res)
        if hazards["truncated"] or any(hazards["counts"][k] for k in ("recorded_commands","scaling")):return []
        mode=_fields(x,display[0])
        if mode is None:return []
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
    if native:
        if overlaps([(a,a+4) for a in addresses],mode[1]):return []
        if not all(start<=s["insn_va"]<end for g in groups[:-1] for s in g):return []
        # Prevent enlargement of an unrelated screen-sized resource solely
        # because its dimensions happen to match. All recognized creations
        # of that size must be the traced scene texture or paired depth.
        known_creation_pairs=[{s["imm_va"] for s in r["creation_sites"]}]
        if depth:known_creation_pairs.append({s["imm_va"] for s in depth["creation_sites"]})
        for f in getattr(res,"findings",()):
            if f.category=="render_target" and (f.data.get("width"),f.data.get("height"))==source:
                ss={s.get("imm_va") for s in f.data.get("sites",()) if s.get("role") in ("width","height")}
                if len(ss)!=2 or ss not in known_creation_pairs:return []
        from .surface_budget import presentation
        from .display_compatibility import COLOR,DEPTH
        old= presentation({**mode[0],"width":source[0],"height":source[1]})
        new= presentation({**mode[0],"width":TARGET[0],"height":TARGET[1]})
        bpp=COLOR[r["format"]]+(DEPTH[depth["format"]] if depth else 0)
        old_bytes=old["known_backbuffer_depth_bytes"]+source[0]*source[1]*bpp
        new_bytes=new["known_backbuffer_depth_bytes"]+scene[0]*scene[1]*bpp
        if new_bytes>=ram_mb*1048576:return []
    viewport_words={iv["slot"]+i*4 for i in range(6)}|{ov["slot"]+i*4 for i in range(6)}
    if viewport_words.intersection(r["handle_slots"]):return []
    related=set(r["handle_slots"])|viewport_words|set(range(vertex,vertex+96,4))
    for a in related:
        values=refs.get(a,())
        if len(values)>256 or any(not start<=v<=end for v in values):return []
    if not refs.get(vertex) or not all(refs.get(a) for a in r["handle_slots"]):return []
    if len(set(refs[vertex]))!=1 or not ov["call_va"]<refs[vertex][0]<r["draw_call"]:return []
    hud=r.get("hud_geometry") if hybrid else None
    if hybrid:
        if not hud:return []
        hv=hud["vertex_va"]
        if overlaps([(hv,hv+80)],[(vertex,vertex+96)]+[(a,a+4) for a in addresses]+[(a,a+4) for a in related]):return []
        if len(refs.get(hv,()))!=1 or not r["draw_call"]<refs[hv][0]<hud["draw_call"]:return []
        if any(v!=refs[hv][0] for a in range(hv,hv+80,4) for v in refs.get(a,())):return []
        hud_raw=x.read_va(hv,80)
        if hud_raw is None or len(hud_raw)!=80:return []
    raw=x.read_va(vertex,96)
    if raw is None or len(raw)!=96:return []
    group=((NATIVE_PREFIX if scene==TARGET else ENHANCED_PREFIX) if native else PREFIX)+"640x480-to-720p"
    if hybrid:group=(NATIVE_PREFIX if scene==TARGET else HYBRID_PREFIX)+"640x480-to-720p-hud"
    if native and scene!=TARGET:group+=f"-scene-{scene[0]}x{scene[1]}"
    recipes=[]
    def add(va,old,new,label):
        if old!=new:recipes.append(Recipe(group+"-"+str(len(recipes)),label,va,old,new,category=("native composite hypothesis" if scene==TARGET else "hybrid hypothesis" if hybrid else "enhanced internal hypothesis") if native else "sd composite",group=group,confidence="probable"))
    edits=[(ds,"HD backbuffer dimensions",TARGET),(ov["sites"],"HD output viewport",TARGET)]
    if native:
        edits.extend([(r["creation_sites"],"Scene texture",scene),(iv["sites"],"Scene viewport",scene)])
        if depth:edits.append((depth["creation_sites"],"Paired depth surface",scene))
    for g,label,dims in edits:
        for s,n in zip(g,dims):
            old=struct.pack("<I",s["imm"])
            if x.read_va(s["imm_va"],4)!=old:return []
            add(s["imm_va"],old,struct.pack("<I",n),label)
    # Keep the original half-pixel convention. Native-oriented sampling
    # uses the enlarged texel extent, rather than magnifying the SD scene.
    offset=geo["half_pixel_offset"]
    for i,v in enumerate(struct.iter_unpack("<6f",raw)):
        if native:
            for axis in (0,1):
                pos=offset+(v[axis]-offset)*TARGET[axis]/source[axis]
                uv=v[4+axis]*scene[axis]/source[axis]
                add(vertex+i*24+axis*4,struct.pack("<f",v[axis]),struct.pack("<f",pos),"Match HD output quad extent")
                add(vertex+i*24+(4+axis)*4,struct.pack("<f",v[4+axis]),struct.pack("<f",uv),"Match HD scene texel extent")
        else:
            for axis,new in ((0,(v[0]-offset)*1.5+160+offset),(1,(v[1]-offset)*1.5+offset)):
                add(vertex+i*24+axis*4,struct.pack("<f",v[axis]),struct.pack("<f",new),"Scale and center original 4:3 composite geometry")
    if hybrid:
        # Preserve 4:3 UI shape using centered height-relative fit. Preserve
        # Z/RHW and diffuse bits. Actual UI intent/input mapping unverified.
        for i,v in enumerate(struct.iter_unpack("<4fI",hud_raw)):
            for axis,n in ((0,v[0]*1.5+160),(1,v[1]*1.5)):
                add(hv+i*20+axis*4,struct.pack("<f",v[axis]),struct.pack("<f",n),"Map original output UI geometry")
    if not recipes:return []
    ids=[r.id for r in recipes]
    for recipe in recipes:recipe.depends_on=[i for i in ids if i!=recipe.id]
    if native:
        enhanced=scene!=TARGET
        title=(f"Enhanced internal {scene[0]} × {scene[1]} · 720p output" if enhanced else "Native-oriented 720p · enlarge original scene and composite")
        if hybrid:title=(f"Hybrid hypothesis · {scene[0]} × {scene[1]} scene + HD output UI" if enhanced else "Native-oriented 720p · scene and separate output UI")
        return [Experiment(group,title,
            "Coordinate the original scene allocation, viewport, paired depth, output mode and sampling geometry.",
            "ready",("One traced scene texture drawn before sampling into the output backbuffer; complete checked dimensions and literal texel UVs.",
                     f"Nominal identified original/target graphics bytes: {old_bytes} / {new_bytes}; excludes other allocations and layout overhead."),
            (("Fixed higher-detail internal raster hypothesis, NOT native 720p or dynamic adaptive rendering." if enhanced else "Native raster unverified.")+" Hardware fit, scene projection, HUD, culling, shader coordinates and dynamic aliases require gameplay checks.",
             "Preserves original format, depth semantics and timing; does not establish correct widescreen framing."),
            tuple(recipes),"probable",(("enhanced scene texture" if enhanced else "native scene texture"),"HD output","paired viewport","composite geometry","texel UV")+(("paired depth surface",) if depth else ())+(("separate output UI geometry",) if hybrid else ()),TARGET,
            estimated_color_savings_bytes=(TARGET[0]*TARGET[1]-scene[0]*scene[1])*COLOR[r["format"]] if enhanced else None,
            estimated_depth_savings_bytes=(TARGET[0]*TARGET[1]-scene[0]*scene[1])*DEPTH[depth["format"]] if enhanced and depth else None)]
    return [Experiment(group,"720p output · preserve original 640 × 480 scene",
        "Adapt the recognized SD compositor, not the internal rendering allocations.",
        "ready",("Exact SD output, fixed linear render texture, explicit viewports and literal composite geometry.",),
        ("Experimental 720p output, NOT native HD rendering. The 4:3 picture is centered; side regions may require a clear operation. Verify actual output mode, HUD, borders, timing and memory on Xbox.",),
        tuple(recipes),"probable",("HD output","output viewport","composite geometry"),TARGET)]

def variants(x,res,*,target=TARGET,cable="component"):
    from .test_lab import preflight
    if target!=TARGET or cable!="component":return []
    return [e for e in candidates(x,res) if not preflight(x,res,e)[0]]

def native_variants(x,res,*,target=TARGET,cable="component",ram_mb=64):
    from .test_lab import preflight
    if target!=TARGET or cable!="component":return []
    return [e for hybrid in (False,True) for e in candidates(x,res,native=True,ram_mb=ram_mb,hybrid=hybrid) if not preflight(x,res,e)[0]]

def enhanced_variants(x,res,*,target=TARGET,cable="component",ram_mb=64):
    from .test_lab import preflight
    if target!=TARGET or cable!="component":return []
    return [e for dims in ENHANCED for hybrid in (True,False) for e in candidates(x,res,native=True,ram_mb=ram_mb,scene=dims,hybrid=hybrid) if not preflight(x,res,e)[0]]

def preflight(x,res,e):
    def matches(prefix):return e.key.startswith(prefix) or any((r.group or "").startswith(prefix) or r.id.startswith(prefix) for r in e.recipes)
    enhanced=matches(ENHANCED_PREFIX) or matches(HYBRID_PREFIX)
    native=matches(NATIVE_PREFIX) or enhanced
    if not native and not matches(PREFIX):return []
    def identity(r):return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    selected=sorted(identity(r) for r in e.recipes)
    if e.target!=TARGET:return ["SD-to-HD compositor requires its entire reconstructed coordinated group."]
    for c in (c for dims in (ENHANCED if enhanced else (TARGET,)) for hybrid in ((False,True) if native else (False,)) for c in candidates(x,res,native=native,scene=dims,hybrid=hybrid)):
        if c.key==e.key and sorted(map(identity,c.recipes))==selected:return []
        if native and e.key.startswith("research-memory-recovery-"):
            from .memory_recovery import variants
            if any(v.key==e.key and sorted(map(identity,v.recipes))==selected for _,v in variants(x,res,c,validate=False)):return []
    return ["SD-to-HD compositor requires its entire reconstructed coordinated group."]

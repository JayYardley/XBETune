"""Narrow coordinated native-oriented mode hypothesis, not verified raster.

Use only unique linked progressive creation and origin-zero viewport
structures, exact decoded immediate sites and a direct caller relationship.
No independent scene texture, HD mode, or injected compositor is required.
Unresolved engines continue through the existing research paths.
"""
import struct
from .patch import Recipe,PatchError
from .display_compatibility import COLOR,DEPTH
from .surface_budget import presentation,peak,Allocation

TARGET=(1280,720)
PREFIX="research-native-mode-"
SOURCE=(640,480)
SOURCES=(SOURCE,(720,480))

def _related(res,a,b):
    if type(a)!=int or type(b)!=int:return False
    if a==b:return True
    callers=getattr(res,"callers",{})
    return a in callers.get(b,()) or b in callers.get(a,())

def _unbranched(f):
    return f.data.get("branch_group") is None and not f.data.get("guard") and not f.data.get("video_aware")

def _fields(x,f,*,allow_aa=False):
    from .research_patch import _checked_immediate
    fields=f.data.get("fields",{})
    if not isinstance(fields,dict):return None
    flags=fields.get("Flags")
    if type(flags)!=int or flags not in (0x40,0x50):return None
    sample=fields.get("MultiSampleType")
    if type(sample)!=int or sample not in ((0x11,0x1021,0x1022) if allow_aa else (0x11,)):return None
    expected={"Flags":flags,"SwapEffect":1,"MultiSampleType":sample}
    if any(fields.get(k)!=v for k,v in expected.items()):return None
    count=fields.get("BackBufferCount");fmt=fields.get("BackBufferFormat")
    enabled=fields.get("EnableAutoDepthStencil");depth=fields.get("AutoDepthStencilFormat")
    if type(count)!=int or count not in (0,1,2,3) or type(fmt)!=int or fmt not in COLOR:return None
    if type(enabled)!=int or enabled not in (0,1):return None
    if enabled and (type(depth)!=int or depth not in DEPTH):return None
    required={**expected,"BackBufferCount":count,"BackBufferFormat":fmt,"EnableAutoDepthStencil":enabled}
    if enabled:required["AutoDepthStencilFormat"]=depth
    # Refresh is optional only if there is no decoded field; never rewrite it.
    if "FullScreen_RefreshRateInHz" in fields:
        refresh=fields["FullScreen_RefreshRateInHz"]
        if type(refresh)!=int or refresh not in (0,60):return None
        required["FullScreen_RefreshRateInHz"]=refresh
    spans=[]
    for role,value in required.items():
        sites=[s for s in f.data.get("sites",()) if s.get("role")==role]
        if len(sites)!=1:return None
        s=sites[0]
        if s.get("imm")!=value or not _checked_immediate(x,s):return None
        va=s["imm_va"];sec=x.section_of_va(va)
        if not sec or not sec.executable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size):return None
        if x.read_va(va,4)!=struct.pack("<I",value):return None
        spans.append((va,va+4))
    if any(a<d and c<b for i,(a,b) in enumerate(spans) for c,d in spans[i+1:]):return None
    return required,spans

def candidate(x,res,*,target=TARGET,ram_mb=64,projection=False,scale_factor=None):
    from .internal_resolution import pair,overlaps
    from .test_lab import Experiment
    if target!=TARGET or ram_mb not in (64,128,256):return None
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return None
    fs=getattr(res,"findings",())
    displays=[f for f in fs if f.category=="resolution_setup" and f.data.get("linked")]
    viewports=[f for f in fs if f.category=="viewport_setup" and f.data.get("linked")]
    if not 1<=len(displays)<=8 or len(viewports)>32:return None
    from .native_display_scope import display_group,viewport_complete,implicit_primary
    try:scope=display_group(x,res,displays)
    except (PatchError,ValueError,TypeError,AttributeError,KeyError):return None
    if scope is None:return None
    d,resets,has_reset=scope
    if not all(_unbranched(f) for f in displays):return None
    source=(d.data.get("width"),d.data.get("height"))
    if source not in SOURCES:return None
    try:
        if not viewport_complete(x,res,viewports):return None
    except (PatchError,ValueError,TypeError,AttributeError,KeyError):return None
    if len(viewports)<=1:
        primary=viewports
    else:
        from .viewport_ownership import primary_viewports
        primary=primary_viewports(x,res,viewports,source)
        if not primary:return None
    for v in primary:
        if v.data.get("linked")!="D3DDevice_SetViewport" or not _unbranched(v) or not any(_related(res,f.func_va,v.func_va) for f in displays):return None
        if (v.data.get("width"),v.data.get("height"))!=source or v.data.get("origin")!=[0,0]:return None
    # Do not convert a known screen-sized secondary target, inset viewport,
    # mode-dependent alternative or existing compositor in this narrow path.
    if any(f.category in ("screen_framing","mode_dependent_resolution") or
           (f.category=="render_target" and (f.data.get("width"),f.data.get("height"))==source)
           for f in fs):return None
    if any(f.category=="resolution_setup" and f is not d and f.data.get("branch_group") is not None for f in fs):return None
    from .graphics_contracts import inventory
    hazards=inventory(res)
    if hazards["truncated"] or hazards["counts"]["recorded_commands"]:return None
    implicit=not viewports
    if implicit:
        try:
            if not d.data.get("presentation_calls") or not implicit_primary(x,res,d,hazards):return None
        except (PatchError,ValueError,TypeError,AttributeError,KeyError):return None
    if has_reset and any(hazards["counts"][k] for k in ("scaling","fast_target","copy","tile","display_persistence")):return None
    from .scale_contract import FACTORS,unit_site
    if scale_factor is not None and (type(scale_factor)!=float or scale_factor not in FACTORS):return None
    scale=None
    if hazards["counts"]["scaling"]:
        if hazards["counts"]["scaling"]!=1 or any(hazards["counts"][k] for k in ("fast_target","copy","copy_state","tile")):return None
        if any(f.category=="render_target" for f in fs):return None
        try:scale=unit_site(x,res)
        except (PatchError,ValueError,TypeError,AttributeError,KeyError):return None
        if not _related(res,d.func_va,scale["function_va"]) and not any(_related(res,v.func_va,scale["function_va"]) for v in primary):return None
        from .nv2a_dependencies import summary
        inline=summary(res)
        if inline["truncated"] or any(inline["counts"][k] for k in ("runtime_aa","surface_format","surface_pitch","surface_offsets")):return None
    if scale_factor is not None and (scale is None or projection):return None
    fields=_fields(x,d,allow_aa=True)
    dp=pair(x,d)
    if fields is None or not dp or overlaps(dp,fields[1]):return None
    spans=list(dp)+fields[1]
    for reset in resets:
        if (reset.data.get("width"),reset.data.get("height"))!=source:return None
        rp=pair(x,reset);rf=_fields(x,reset,allow_aa=True)
        if not rp or not rf or rf[0]!=fields[0] or overlaps(rp,rf[1]) or overlaps(list(rp)+rf[1],spans):return None
        spans.extend(list(rp)+rf[1])
    for v in primary:
        vp=pair(x,v)
        if not vp or overlaps(vp,spans):return None
        spans.extend(vp)
    # Never mutate a shared immediate in an independently identified viewport.
    for v in viewports:
        if any(v is q for q in primary):continue
        vp=pair(x,v)
        if not vp or overlaps(vp,spans):return None
    known=fields[0]
    from .video_table import progressive_target_flags
    contracts=[progressive_target_flags(x,res,f,source,TARGET,known["Flags"]) for f in (d,*resets)]
    flag_contract=None
    if any(contracts):
        if not all(contracts) or len({v["flags"] for v in contracts})!=1:return None
        flag_contract=contracts[0]
    if scale and (known["MultiSampleType"]!=0x11 or overlaps([scale["sequence_span"]],spans)):return None
    if implicit and known["MultiSampleType"]!=0x11:return None
    if known["MultiSampleType"]!=0x11:
        # Keep the first AA path narrow: no known manual target allocations,
        # copy or tile paths, fast target changes or inline AA/layout leads.
        if any(f.category=="render_target" for f in fs) or any(hazards["counts"][k] for k in ("fast_target","copy","copy_state","tile")):return None
        from .nv2a_dependencies import summary
        inline=summary(res)
        if inline["truncated"] or any(inline["counts"][k] for k in ("runtime_aa","surface_format","surface_pitch","surface_offsets")):return None
    old=presentation({**known,"width":source[0],"height":source[1]})
    new=presentation({**known,"width":TARGET[0],"height":TARGET[1]})
    if not old["depth_known"] or not new["depth_known"]:return None
    if new["known_backbuffer_depth_bytes"]>=ram_mb*1048576:return None
    # Deliberately hypothetical overlap; real transitions may differ.
    transition=peak([Allocation("old-mode",old["known_backbuffer_depth_bytes"],0,2),
                     Allocation("new-mode",new["known_backbuffer_depth_bytes"],1,3)])
    from .tile_budget import presentation_scenario
    tiled=presentation_scenario({**known,"width":TARGET[0],"height":TARGET[1]})
    tile_note=(" Modeled tiled primary bytes: %d; full automatic depth tag demand: %d (unverified profile)." % (tiled["modeled_primary_bytes"],tiled["full_depth_tags_requested"])) if tiled["available"] else ""
    recipes=[]
    group=PREFIX+f"{source[0]}x{source[1]}-to-720p"
    if has_reset:group+="-reset-coordinated"
    if implicit:group+="-default-viewport"
    for label,f in [("Linked backbuffer",d)]+[("Linked reset backbuffer",r) for r in resets]+[("Linked viewport",v) for v in primary]:
        for role,value,next_value in zip(("width","height"),source,TARGET):
            s=next(s for s in f.data["sites"] if s["role"]==role)
            va=s["imm_va"];before=struct.pack("<I",value)
            if x.read_va(va,4)!=before:return None
            recipes.append(Recipe(group+"-"+str(len(recipes)),label+" "+role,va,before,struct.pack("<I",next_value),
                                  category="native mode hypothesis",group=group,confidence="probable"))
    if flag_contract and flag_contract["flags"]!=known["Flags"]:
        group+="-mode-flags"
        for i,r in enumerate(recipes):r.id=group+"-"+str(i);r.group=group
        for f in (d,*resets):
            s=next(s for s in f.data["sites"] if s["role"]=="Flags")
            recipes.append(Recipe(group+"-"+str(len(recipes)),"Linked selector presentation flags",s["imm_va"],
                                  struct.pack("<I",known["Flags"]),struct.pack("<I",flag_contract["flags"]),
                                  category="native mode hypothesis",group=group,confidence="probable"))
    if projection:
        # Only one independently established 4:3 horizontal-ratio consumer;
        # preserve the original no-projection sibling for fault isolation.
        if source!=(640,480) or known["Flags"]!=0x40:return None
        from .screen_space import automatic_ratio_blocker
        if automatic_ratio_blocker(fs,TARGET,TARGET) or any(f.category=="widescreen_path" for f in fs):return None
        ratios=[f for f in fs if f.category=="projection_ratio_flow" and f.data.get("candidate_eligible")]
        if len(ratios)!=1:return None
        f=ratios[0];const=f.data.get("const") or {};va=const.get("va");bits=const.get("bits")
        if type(va)!=int or type(bits)!=int or not 0<=bits<=0xffffffff or f.data.get("shared"):return None
        if not _related(res,d.func_va,f.func_va):return None
        ratio_bytes=struct.pack("<I",bits);value=struct.unpack("<f",ratio_bytes)[0]
        rep=f.data.get("representation")
        if rep not in ("aspect","inverse_aspect"):return None
        expected_ratio=4/3 if rep=="aspect" else 3/4
        if abs(value-expected_ratio)>1e-5 or x.read_va(va,4)!=ratio_bytes:return None
        sec=x.section_of_va(va)
        if not sec or sec.executable or not sec.flags&2 or va+4>sec.vaddr+min(sec.vsize,sec.raw_size) or overlaps([(va,va+4)],spans):return None
        group+="-projection"
        for i,r in enumerate(recipes):r.id=group+"-"+str(i);r.group=group
        recipes.append(Recipe(group+"-ratio","Linked horizontal projection ratio",va,ratio_bytes,struct.pack("<f",16/9 if rep=="aspect" else 9/16),category="native mode hypothesis",group=group,confidence="probable"))
    if scale_factor is not None:
        group+=f"-scale-factor-{int(scale_factor*1000)}"
        for i,r in enumerate(recipes):r.id=group+"-"+str(i);r.group=group
        for role,va in zip(("x","y"),scale["argument_vas"]):
            recipes.append(Recipe(group+"-"+role,"Existing scale factor "+role,va,struct.pack("<f",1.),struct.pack("<f",scale_factor),category="experimental backbuffer scale",group=group,confidence="probable"))
    ids=[r.id for r in recipes]
    for r in recipes:r.depends_on=[i for i in ids if i!=r.id]
    evidence=(f"Linked progressive mode and {len(primary)} full origin-zero viewport(s); exact immediate sites and direct function relationship.",
              "Nominal original/new backbuffer+automatic depth bytes: %d / %d; hypothetical overlap: %d."%
              (old["known_backbuffer_depth_bytes"],new["known_backbuffer_depth_bytes"],transition["known_peak_bytes"])+tile_note)
    if flag_contract:evidence+=("Linked packed selector requires target flags 0x%X; runtime acceptance unverified." % flag_contract["flags"],)
    else:evidence+=("Target selector flag contract unresolved; existing flags retained as an experimental request.",)
    if has_reset:evidence+=("All recognized initialization/reset consumers share compatible coordinated dimensions; reset success unverified.",)
    if implicit:evidence+=("No recognized explicit viewport calls; positive local default-target draw/presentation sequence. Default viewport behavior remains a hypothesis.",)
    if scale:evidence+=("Existing unique conventional scale call; factor "+str(scale_factor if scale_factor is not None else 1.)+" is an API input, not measured raster.",)
    return Experiment(group,(f"Experimental 720p · existing scale factor {scale_factor:g}" if scale_factor is not None else "Native-oriented 720p · coordinated display, viewport and projection" if projection else "Native-oriented 720p · coordinated display and viewport"),
        "Resize linked primary creation and viewport together, preserving original depth, format, samples and timing.",
        "ready",evidence,
        ("Native raster, actual output, other resource consumers, aspect and hardware fit are unverified.",
         "No separate compositor or depth-format change; verify scene pixels, HUD, input and transitions.",
         "Tiled storage and compression are conditional estimates, not physical allocation evidence."),
        tuple(recipes),"probable",("native mode hypothesis","backbuffer","viewport")+(("linked projection ratio",) if projection else ())+(("fixed scale factor experiment",) if scale_factor is not None else ()),TARGET)

def is_candidate(e):
    return e.key.startswith(PREFIX) or any((r.group or "").startswith(PREFIX) or r.id.startswith(PREFIX) for r in e.recipes)

def preflight(x,res,e):
    if not is_candidate(e):return []
    def ident(r):return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    from .scale_contract import FACTORS
    modes=((False,None),(True,None))+tuple((False,v) for v in FACTORS)
    for projection,factor in modes:
        expected=candidate(x,res,target=e.target,projection=projection,scale_factor=factor)
        if expected is None:continue
        if expected.key==e.key and sorted(map(ident,e.recipes))==sorted(map(ident,expected.recipes)):return []
        if e.key.startswith("research-memory-recovery-") and factor is None:
            from .memory_recovery import variants
            if any(v.key==e.key and sorted(map(ident,v.recipes))==sorted(map(ident,e.recipes)) for _,v in variants(x,res,expected,validate=False)):return []
    return ["Native mode hypothesis requires its full reconstructed display and viewport group."]

"""Narrow coordinated native-oriented mode hypothesis, not verified raster.

Use only unique linked progressive creation and origin-zero viewport
structures, exact decoded immediate sites and a direct caller relationship.
No independent scene texture, HD mode, or injected compositor is required.
Unresolved engines continue through the existing research paths.
"""
import struct
from .patch import Recipe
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

def _fields(x,f):
    from .research_patch import _checked_immediate
    fields=f.data.get("fields",{})
    if not isinstance(fields,dict):return None
    flags=fields.get("Flags")
    if type(flags)!=int or flags not in (0x40,0x50):return None
    expected={"Flags":flags,"SwapEffect":1,"MultiSampleType":0x11}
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

def candidate(x,res,*,target=TARGET,ram_mb=64):
    from .internal_resolution import pair,overlaps
    from .test_lab import Experiment
    if target!=TARGET or ram_mb not in (64,128,256):return None
    if getattr(res,"xbe",None) is None or res.xbe.sha256()!=x.sha256():return None
    fs=getattr(res,"findings",())
    displays=[f for f in fs if f.category=="resolution_setup" and f.data.get("linked")]
    viewports=[f for f in fs if f.category=="viewport_setup" and f.data.get("linked")]
    if len(displays)!=1 or len(viewports)!=1:return None
    d,v=displays[0],viewports[0]
    if d.data.get("linked")!="Direct3D_CreateDevice" or v.data.get("linked")!="D3DDevice_SetViewport":return None
    if not _unbranched(d) or not _unbranched(v) or not _related(res,d.func_va,v.func_va):return None
    source=(d.data.get("width"),d.data.get("height"))
    if source not in SOURCES or (v.data.get("width"),v.data.get("height"))!=source or v.data.get("origin")!=[0,0]:return None
    # Do not convert a known screen-sized secondary target, inset viewport,
    # mode-dependent alternative or existing compositor in this narrow path.
    if any(f.category in ("screen_framing","mode_dependent_resolution") or
           (f.category=="render_target" and (f.data.get("width"),f.data.get("height"))==source)
           for f in fs):return None
    if any(f.category=="resolution_setup" and f is not d and f.data.get("branch_group") is not None for f in fs):return None
    from .graphics_contracts import inventory
    hazards=inventory(res)
    if hazards["truncated"] or any(hazards["counts"][k] for k in ("recorded_commands","scaling")):return None
    fields=_fields(x,d)
    dp=pair(x,d);vp=pair(x,v)
    if fields is None or not dp or not vp or overlaps(dp,vp) or overlaps(dp+vp,fields[1]):return None
    known=fields[0]
    old=presentation({**known,"width":source[0],"height":source[1]})
    new=presentation({**known,"width":TARGET[0],"height":TARGET[1]})
    if not old["depth_known"] or not new["depth_known"]:return None
    if new["known_backbuffer_depth_bytes"]>=ram_mb*1048576:return None
    # Deliberately hypothetical overlap; real transitions may differ.
    transition=peak([Allocation("old-mode",old["known_backbuffer_depth_bytes"],0,2),
                     Allocation("new-mode",new["known_backbuffer_depth_bytes"],1,3)])
    recipes=[]
    group=PREFIX+f"{source[0]}x{source[1]}-to-720p"
    for label,f in (("Linked backbuffer",d),("Linked viewport",v)):
        for role,value,next_value in zip(("width","height"),source,TARGET):
            s=next(s for s in f.data["sites"] if s["role"]==role)
            va=s["imm_va"];before=struct.pack("<I",value)
            if x.read_va(va,4)!=before:return None
            recipes.append(Recipe(group+"-"+str(len(recipes)),label+" "+role,va,before,struct.pack("<I",next_value),
                                  category="native mode hypothesis",group=group,confidence="probable"))
    ids=[r.id for r in recipes]
    for r in recipes:r.depends_on=[i for i in ids if i!=r.id]
    return Experiment(group,"Native-oriented 720p · coordinated display and viewport",
        "Resize linked primary creation and viewport together, preserving original depth, format, samples and timing.",
        "ready",("Unique linked progressive mode and full origin-zero viewport; exact immediate sites and direct function relationship.",
                 "Nominal original/new backbuffer+automatic depth bytes: %d / %d; hypothetical overlap: %d."%
                 (old["known_backbuffer_depth_bytes"],new["known_backbuffer_depth_bytes"],transition["known_peak_bytes"])),
        ("Native raster, actual output, other resource consumers, aspect and hardware fit are unverified.",
         "No separate compositor or depth-format change; verify scene pixels, HUD, input and transitions."),
        tuple(recipes),"probable",("native mode hypothesis","backbuffer","viewport"),TARGET)

def is_candidate(e):
    return e.key.startswith(PREFIX) or any((r.group or "").startswith(PREFIX) or r.id.startswith(PREFIX) for r in e.recipes)

def preflight(x,res,e):
    if not is_candidate(e):return []
    def ident(r):return (r.id,r.va,r.expected,r.new,r.group,r.category,tuple(sorted(r.depends_on)))
    expected=candidate(x,res,target=e.target)
    if expected is None or expected.key!=e.key or sorted(map(ident,e.recipes))!=sorted(map(ident,expected.recipes)):
        return ["Native mode hypothesis requires its full reconstructed display and viewport group."]
    return []

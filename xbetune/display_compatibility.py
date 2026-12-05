"""Conservative cross-feature checks on exact, changed presentation fields.

Xbox constants: Cxbx-Reloaded XbD3D8Types.h (see docs/DISPLAY-COMPATIBILITY.md).
PC Direct3D 8 rules are investigation warnings, not Xbox compatibility proof.
Unchanged structures and incomplete immediate evidence never authorize edits.
"""
from dataclasses import dataclass
import struct

@dataclass(frozen=True)
class Issue:
    code:str
    level:str
    message:str

COLOR={0x05:2,0x11:2,0x06:4,0x07:4,0x12:4,0x1e:4,0x03:2,0x1c:2,0x10:2}
DEPTH={0x2a:4,0x2b:4,0x2c:2,0x2d:2,0x2e:4,0x2f:4,0x30:2,0x31:2}
STENCIL={0x2a,0x2b,0x2e,0x2f}
FLOAT_DEPTH={0x2b,0x2d,0x2f,0x31}
ALPHA_COLOR={0x06,0x12,0x10}
AA={0x0011:(1,1),0x1021:(2,1),0x1121:(2,1),0x2021:(2,1),0x2012:(1,2),
    0x1022:(2,2),0x1222:(2,2),0x2022:(2,2),0x2222:(2,2),0x1233:(3,3),0x2233:(3,3)}

def evaluate(before,after,target):
    """Only flag actual changes. Missing fields remain unknown, never defaulted."""
    changed={k for k in before.keys()&after.keys() if before[k]!=after[k]}
    if not changed:return []
    issues=[]
    def add(code,level,message):issues.append(Issue(code,level,message))
    def warn(code,message):add(code,"warning",message)
    flags=after.get("Flags");old_flags=before.get("Flags")
    aa=after.get("MultiSampleType");fmt=after.get("BackBufferFormat")
    depth=after.get("AutoDepthStencilFormat");enabled=after.get("EnableAutoDepthStencil")
    count=after.get("BackBufferCount");swap=after.get("SwapEffect")
    w,h=after.get("width"),after.get("height")
    if flags is not None:
        if flags&0x60==0x60:
            add("scan_flags","block" if "Flags" in changed and old_flags&0x60!=0x60 else "warning",
                "Presentation flags select both interlaced and progressive scan; verify the intended output mode.")
        if target==(1280,720) and flags&0x20:
            warn("hd_interlace","720p target retains an interlaced flag; the actual output may not be 720p.")
        if target==(1920,1080) and flags&0x40:
            warn("1080i_progressive","1080i target retains a progressive flag; verify output mode.")
        if target in ((1280,720),(1920,1080)) and flags&0x100:
            warn("sd_pixel_aspect","HD target retains the 10:11 pixel-aspect flag; inspect projection and output mode.")
        if flags&1 and aa in AA and aa!=0x0011:
            warn("lockable_aa","Lockable backbuffer and antialiasing coexist; check Xbox runtime support and readback/resolve callers.")
    if aa is not None and aa not in AA:
        warn("unknown_aa","Unrecognized Xbox multisampling encoding; do not assume sample count or compatibility.")
    if aa in AA and aa!=0x0011 and swap is not None and swap!=1:
        warn("swap_aa","Antialiasing with a non-discard swap effect needs Xbox-specific verification (PC Direct3D 8 restricts this combination).")
    if swap in (3,4) and count is not None and count>1:
        warn("swap_count","Copy-style swap effect with multiple backbuffers needs Xbox-specific verification.")
    if enabled==1 and depth is not None and depth not in DEPTH:
        warn("unknown_depth","Automatic depth is enabled but the format is not recognized.")
    if "AutoDepthStencilFormat" in changed and enabled!=0:
        original=before["AutoDepthStencilFormat"]
        if original in STENCIL and depth not in STENCIL:
            add("stencil_loss","block","Automatic format change removes stencil capability; prove that all stencil consumers are absent before conversion.")
        if (original in FLOAT_DEPTH)!=(depth in FLOAT_DEPTH):
            add("depth_representation","block","Automatic format change switches fixed/floating depth representation; dependent depth semantics must be verified.")
    if "EnableAutoDepthStencil" in changed and before["EnableAutoDepthStencil"]==1 and enabled==0:
        add("depth_disable","block","Automatic depth removal is unsupported without proof of replacement depth surfaces and consumers.")
    if "BackBufferFormat" in changed:
        original=before["BackBufferFormat"]
        if original in ALPHA_COLOR and fmt not in ALPHA_COLOR:
            add("alpha_loss","block","Automatic backbuffer conversion removes alpha storage; prove dependent blending and readback behavior first.")
        if COLOR.get(original)!=COLOR.get(fmt):
            warn("color_layout","Backbuffer byte width changes; check pitch, copies, framebuffer textures and CPU readback.")
    if "BackBufferCount" in changed and count is not None and count<before["BackBufferCount"]:
        warn("buffer_consumers","Reduced backbuffer count; verify explicit backbuffer indices and presentation dependencies.")
    if "MultiSampleType" in changed:
        warn("paired_surfaces","Multisampling changed; verify manually created render targets, depth surfaces and resolve operations use compatible settings.")
    from .surface_budget import presentation
    budget=presentation(after)
    bytes_=budget["known_backbuffer_depth_bytes"]
    if bytes_ is not None and bytes_>=64*1024*1024:
        warn("stock_ram_pressure","Nominal backbuffer/depth storage alone reaches stock 64 MiB RAM; investigate reduced graphics settings before hardware testing.")
    if changed&{"width","height","BackBufferFormat","AutoDepthStencilFormat","MultiSampleType","BackBufferCount"}:
        from .tile_budget import presentation_scenario
        tiled=presentation_scenario(after)
        if tiled["available"] and tiled["full_depth_tags_exceed_assumed_capacity"]:
            warn("modeled_depth_tag_pressure","Hypothetical full-depth compression exceeds the planning tag capacity. Verify real tile configuration; this is not a RAM shortage or proof that compression is enabled.")
    return issues

def assess(xbe,res,experiment):
    """Resolve only exact decoded four-byte immediate writes on touched structures."""
    from .research_patch import _checked_immediate
    from .render_dependencies import inventory,compatibility
    from .nv2a_dependencies import compatibility as gpu_compatibility,summary as gpu_summary,layout_compatibility
    from .graphics_contracts import inventory as contracts,warnings as contract_warnings
    out=[]
    dependencies=None
    hazards=None
    for f in getattr(res,"findings",()):
        if f.category!="resolution_setup":continue
        data=f.data
        if not data.get("linked") and len(data.get("fields",{}))<3:continue
        before={};after={};touched=False
        for site in data.get("sites",()):
            if not _checked_immediate(xbe,site):continue
            role=site.get("role");va=site["imm_va"];value=site["imm"]
            if role not in ("width","height") and data.get("fields",{}).get(role)!=value:continue
            old=struct.pack("<I",value)
            if xbe.read_va(va,4)!=old:continue
            overlaps=[r for r in experiment.recipes if r.va<va+4 and va<r.va+len(r.new)]
            if overlaps:
                touched=True
                if len(overlaps)!=1 or overlaps[0].va!=va or overlaps[0].expected!=old or len(overlaps[0].new)!=4:continue
                new=struct.unpack("<I",overlaps[0].new)[0]
            else:new=value
            before[role]=value;after[role]=new
        if touched:
            out.extend(evaluate(before,after,experiment.target))
            if any(before[k]!=after[k] for k in before.keys()&after.keys()):
                if dependencies is None:dependencies=inventory(res)
                out.extend(Issue(code,"warning",message) for code,message in compatibility(before,after,dependencies))
                out.extend(Issue(code,"warning",message) for code,message in gpu_compatibility(before,after,gpu_summary(res)))
                out.extend(Issue(code,"warning",message) for code,message in layout_compatibility(before,after,res,experiment.recipes))
                if hazards is None:hazards=contract_warnings(contracts(res))
                out.extend(Issue(code,"warning",message) for code,message in hazards)
    return list(dict.fromkeys(out))

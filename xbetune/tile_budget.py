"""Conditional NV2A tile and depth-compression planning.

No MMIO, actual tile programming or claim about available RAM. The public
nxdk pbkit implementation corroborates eight regions, 16 KiB physical
alignment and a conservative set of supported pitches. The height and
compression-tag assumptions are explicitly exposed, not inferred from an
XBE or treated as proof of an active hardware configuration.
"""
from dataclasses import dataclass
from .surface_budget import align

# Conservative subset used by public nxdk pbkit; not all hardware encodings.
PITCHES=(512,1024,1536,2048,2560,3072,3584,4096,5120,6144,7168,10240,12288,14336,20480,28672)
REGIONS=8
ALIGNMENT=16384
# Planning profile: validate actual tag capacity and granularity on hardware
# before using it to choose a live compression configuration.
TAG_CAPACITY=76800
TAG_BYTES=64
TAG_GRANULARITY=256
HEIGHT_ALIGNMENT=16

def positive(n,name,limit):
    if type(n)!=int or not 1<=n<=limit:raise ValueError("Invalid "+name)
    return n

def layout(width,height,bpp,*,sample_x=1,sample_y=1,pitch=None,depth=False):
    w=positive(width,"width",4096);h=positive(height,"height",4096)
    if type(bpp)!=int or bpp not in (2,4):raise ValueError("Unsupported pixel width")
    sx=positive(sample_x,"horizontal samples",3);sy=positive(sample_y,"vertical samples",3)
    if type(depth)!=bool:raise ValueError("Invalid depth role")
    row=w*bpp*sx
    if pitch is None:pitch=next((p for p in PITCHES if p>=row),None)
    if type(pitch)!=int or pitch not in PITCHES or pitch<row:raise ValueError("Unsupported or undersized modeled tile pitch")
    rows=align(h*sy,HEIGHT_ALIGNMENT)
    size=align(pitch*rows,ALIGNMENT)
    return {"width":w,"height":h,"sample_x":sx,"sample_y":sy,"bpp":bpp,
            "pitch":pitch,"rows":rows,"nominal_bytes":w*h*bpp*sx*sy,
            "modeled_bytes":size,"depth":depth,
            "full_compression_tags":align((size+TAG_BYTES-1)//TAG_BYTES,TAG_GRANULARITY) if depth else 0}

@dataclass(frozen=True)
class Region:
    identity:str
    slot:int
    base:int
    size:int
    pitch:int
    first:int
    last:int
    # Explicit range of full-coverage tags; None means uncompressed.
    # Partial compression is intentionally not modeled.
    tag_start:int|None=None

def validate_regions(regions,*,ram_mb=64,tag_capacity=TAG_CAPACITY):
    """Check a proposed physical plan; no assignment or live availability proof.

    Lifetimes are explicit half-open intervals. Equal identities must be
    identical, aliases are not silently summed. Reuse of a slot or address
    after an earlier lifetime is only a proposal requiring GPU retirement.
    """
    if ram_mb not in (64,128,256):raise ValueError("Unsupported RAM profile")
    positive(tag_capacity,"tag capacity",1<<24)
    unique={}
    for r in regions:
        if not isinstance(r,Region) or not isinstance(r.identity,str) or not r.identity:
            raise ValueError("Missing region identity")
        if r.identity in unique and unique[r.identity]!=r:raise ValueError("Conflicting region identity")
        unique[r.identity]=r
        if len(unique)>256:raise ValueError("Region model limit exceeded")
    rows=list(unique.values());issues=[]
    for r in rows:
        if type(r.slot)!=int or not 0<=r.slot<REGIONS:raise ValueError("Invalid tile slot")
        if (type(r.base)!=int or type(r.size)!=int or r.base<0 or r.size<=0 or
            r.base%ALIGNMENT or r.size%ALIGNMENT or r.base+r.size>ram_mb*1048576):
            raise ValueError("Invalid physical tile range")
        if type(r.pitch)!=int or r.pitch not in PITCHES:raise ValueError("Unsupported modeled pitch")
        if type(r.first)!=int or type(r.last)!=int or not 0<=r.first<r.last:raise ValueError("Invalid lifetime")
        if r.tag_start is not None and (type(r.tag_start)!=int or r.tag_start<0 or r.tag_start%TAG_GRANULARITY):
            raise ValueError("Invalid modeled tag start")
        if r.tag_start is not None and r.tag_start+tag_count(r)>tag_capacity:
            issues.append("compression_capacity:"+r.identity)
    for i,r in enumerate(rows):
        for q in rows[:i]:
            if not (r.first<q.last and q.first<r.last):continue
            if r.slot==q.slot:issues.append("tile_slot_overlap:"+q.identity+":"+r.identity)
            if r.base<q.base+q.size and q.base<r.base+r.size:issues.append("physical_overlap:"+q.identity+":"+r.identity)
            if r.tag_start is not None and q.tag_start is not None and r.tag_start<q.tag_start+tag_count(q) and q.tag_start<r.tag_start+tag_count(r):
                issues.append("compression_tag_overlap:"+q.identity+":"+r.identity)
    stages=sorted({s for r in rows for s in (r.first,r.last)})
    peak_bytes=peak_tags=peak_regions=0
    for s in stages:
        live=[r for r in rows if r.first<=s<r.last]
        peak_bytes=max(peak_bytes,sum(r.size for r in live))
        peak_tags=max(peak_tags,sum(tag_count(r) for r in live))
        peak_regions=max(peak_regions,len(live))
    return {"issues":issues,"modeled_plan_consistent":not issues,
            "peak_region_bytes":peak_bytes,"peak_tags":peak_tags,"peak_regions":peak_regions,
            "hardware_fit_verified":False,"gpu_retirement_verified":False}

def tag_count(r):
    return align((r.size+TAG_BYTES-1)//TAG_BYTES,TAG_GRANULARITY) if r.tag_start is not None else 0

def presentation_scenario(fields):
    """Hypothetical tiled primary surfaces only, never actual D3D allocation.

    Model separate backbuffers and an optional single automatic depth
    allocation; no assumptions about frontbuffer, other surfaces or actual
    tile slot grouping. Do not subtract compressed bytes from RAM.
    """
    from .display_compatibility import COLOR,DEPTH,AA
    from .surface_budget import presentation
    nominal=presentation(fields)
    base={"schema":"xbetune-tile-budget-v1","hardware_fit_verified":False,
          "actual_layout_verified":False,"tag_capacity_assumption":TAG_CAPACITY,
          "tag_bytes_assumption":TAG_BYTES,"tag_granularity_assumption":TAG_GRANULARITY,
          "height_alignment_assumption":HEIGHT_ALIGNMENT,"tile_alignment":ALIGNMENT,
          "tile_slot_limit":REGIONS}
    if nominal["known_backbuffer_depth_bytes"] is None or not nominal["depth_known"]:
        return {**base,"available":False,"reason":"Unknown presentation fields"}
    w,h=fields["width"],fields["height"];sx,sy=AA[fields["MultiSampleType"]]
    try:
        color=layout(w,h,COLOR[fields["BackBufferFormat"]],sample_x=sx,sample_y=sy)
        z=layout(w,h,DEPTH[fields["AutoDepthStencilFormat"]],sample_x=sx,sample_y=sy,depth=True) if fields["EnableAutoDepthStencil"] else None
    except ValueError as exc:return {**base,"available":False,"reason":str(exc)}
    count=max(1,fields["BackBufferCount"])
    size=color["modeled_bytes"]*count+(z["modeled_bytes"] if z else 0)
    tags=z["full_compression_tags"] if z else 0
    return {**base,"available":True,"color":color,"color_count":count,"depth":z,
            "modeled_primary_bytes":size,"nominal_primary_bytes":nominal["known_backbuffer_depth_bytes"],
            "full_depth_tags_requested":tags,"full_depth_tags_exceed_assumed_capacity":tags>TAG_CAPACITY,
            "remaining_tags_if_full_depth_only":max(0,TAG_CAPACITY-tags),
            "other_tile_and_tag_consumers_unknown":True,"compression_saves_allocation_bytes":False}

def checked_changes(x,res,recipes):
    """Summarize exact original-relative before/after presentation changes."""
    from .research_patch import _checked_immediate
    from .allocation_layout import effective
    rows=[]
    for f in getattr(res,"findings",()):
        if f.category!="resolution_setup" or not f.data.get("linked"):continue
        if len(rows)>=32:break
        before={};after={};touched=False;ambiguous=False
        for s in f.data.get("sites",()):
            role=s.get("role")
            if role in ("width","height"):
                if f.data.get(role)!=s.get("imm"):continue
            elif f.data.get("fields",{}).get(role)!=s.get("imm"):continue
            if not _checked_immediate(x,s):continue
            if role in before:ambiguous=True;break
            value=effective(x,s,recipes)
            if value is None:ambiguous=True;break
            before[role]=s["imm"];after[role]=value;touched|=value!=s["imm"]
        if not ambiguous and touched:
            rows.append({"before":presentation_scenario(before),"after":presentation_scenario(after)})
    return rows

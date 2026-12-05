"""Conditional surface arithmetic, not allocator or proof of available memory."""
from dataclasses import dataclass

def _positive(value,name):
    if type(value)!=int or value<=0:raise ValueError(name+" must be a positive integer")
    return value

def align(value,alignment):
    return ((value+_positive(alignment,"alignment")-1)//alignment)*alignment

def surface_bytes(width,height,bpp,*,sample_x=1,sample_y=1,pitch=None,
                  row_alignment=1,height_alignment=1,allocation_alignment=1):
    width,height,bpp=(_positive(v,n) for v,n in ((width,"width"),(height,"height"),(bpp,"bpp")))
    row=width*bpp*_positive(sample_x,"sample_x")
    height*=_positive(sample_y,"sample_y")
    minimum_pitch=align(row,row_alignment)
    if pitch is None:pitch=minimum_pitch
    if type(pitch)!=int or pitch<minimum_pitch or pitch%row_alignment:
        raise ValueError("pitch does not cover row or alignment")
    return align(pitch*align(height,height_alignment),allocation_alignment)

@dataclass(frozen=True)
class Allocation:
    identity:str
    size:int|None
    first:int
    last:int  # exclusive

def peak(allocations):
    """Known-byte lower bound; unknown allocations prevent a complete budget."""
    unique={}
    for a in allocations:
        if not isinstance(a.identity,str) or not a.identity:raise ValueError("allocation identity required")
        if type(a.first)!=int or type(a.last)!=int or not 0<=a.first<a.last:raise ValueError("invalid lifetime")
        if a.size is not None:_positive(a.size,"size")
        old=unique.get(a.identity)
        if old is not None and old!=a:raise ValueError("conflicting allocation identity")
        unique[a.identity]=a
    events={}
    for a in unique.values():
        for stage,sign in ((a.first,1),(a.last,-1)):
            b,u=events.get(stage,(0,0))
            events[stage]=(b+sign*(a.size or 0),u+sign*int(a.size is None))
    live=unknown=maximum=unknown_peak=0
    for stage in sorted(events):
        b,u=events[stage];live+=b;unknown+=u
        maximum=max(maximum,live);unknown_peak=max(unknown_peak,unknown)
    return {"known_peak_bytes":maximum,"unknown_peak_allocations":unknown_peak,
            "complete_for_listed_allocations":not unknown_peak,"hardware_fit_verified":False}

def presentation(fields):
    """Known backbuffer/depth contribution only; no assumed frontbuffer/heap."""
    from .display_compatibility import COLOR,DEPTH,AA
    w,h=fields.get("width"),fields.get("height")
    count=fields.get("BackBufferCount")
    fmt=fields.get("BackBufferFormat");sample=fields.get("MultiSampleType")
    enabled=fields.get("EnableAutoDepthStencil")
    if not (type(w)==type(h)==int and 1<=w<=4096 and 1<=h<=4096 and
            type(count)==int and count in (0,1,2,3) and type(fmt)==type(sample)==int and fmt in COLOR and sample in AA):
        return {"known_backbuffer_depth_bytes":None,"depth_known":False,"complete":False,"hardware_fit_verified":False}
    sx,sy=AA[sample]
    color=surface_bytes(w,h,COLOR[fmt],sample_x=sx,sample_y=sy)*max(1,count)
    depth=0;depth_known=type(enabled)==int and enabled==0
    df=fields.get("AutoDepthStencilFormat")
    if type(enabled)==int and enabled==1 and type(df)==int and df in DEPTH:
        depth=surface_bytes(w,h,DEPTH[df],sample_x=sx,sample_y=sy)
        depth_known=True
    return {"known_backbuffer_depth_bytes":color+depth,"depth_known":depth_known,
            "color_bytes":color,"depth_bytes":depth if depth_known else None,"complete":False,
            "hardware_fit_verified":False}

"""Source-independent compositor geometry for a future reviewed draw.

No pre-existing scene texture or HD rendering path is required to calculate
these vertices. Intended display aspect must be supplied independently of
pixel dimensions (Xbox SD can be anamorphic). This module never draws.
"""
import struct
from .patch import PatchError
from .display_compatibility import COLOR

SOURCE=((640,480),(720,480),(640,576),(720,576))
OUTPUT=(1280,720)
LINEAR=(0x11,0x12,0x1e)
ASPECTS={"4:3":(4,3),"16:9":(16,9)}
FVF=0x104 # XYZRHW | TEX1
PRIMITIVE=6 # TRIANGLESTRIP
STRIDE=24
COUNT=4

def geometry(source,fmt,aspect,*,output=OUTPUT,half_pixel=True):
    """Return deterministic pretransformed vertices and a pixel-edge rectangle.

    Aspect is an independently established display ratio, not source width /
    height. UVs are Xbox linear-texture texel literals. Pixel-center offset
    is a reviewable convention, not a proof of the actual NV2A sample path.
    """
    if (tuple(source) not in SOURCE or tuple(output)!=OUTPUT or fmt not in LINEAR
        or aspect not in ASPECTS or type(half_pixel)!=bool):
        raise PatchError("Unsupported source, output, format or unresolved display aspect")
    sw,sh=source;ow,oh=output;aw,ah=ASPECTS[aspect]
    if ow*ah>=oh*aw:w,h=oh*aw//ah,oh
    else:w,h=ow,ow*ah//aw
    left,top=(ow-w)//2,(oh-h)//2
    right,bottom=left+w,top+h
    offset=-.5 if half_pixel else 0.
    # Explicit triangle strip order: TL, TR, BL, BR.
    vertices=((left+offset,top+offset,0.,1.,0.,0.),
              (right+offset,top+offset,0.,1.,float(sw),0.),
              (left+offset,bottom+offset,0.,1.,0.,float(sh)),
              (right+offset,bottom+offset,0.,1.,float(sw),float(sh)))
    data=b"".join(struct.pack("<6f",*v) for v in vertices)
    return data,{"source_dimensions":list(source),"output_dimensions":list(output),"aspect":aspect,
                 "content_rect":[left,top,right,bottom],"border_clear_required":(w,h)!=(ow,oh),
                 "half_pixel_offset":offset,"texture_format":fmt,"fvf":FVF,"primitive":PRIMITIVE,
                 "vertex_count":COUNT,"vertex_stride":STRIDE,"vertex_bytes":len(data),
                 "nominal_scene_color_bytes":sw*sh*COLOR[fmt],
                 "nominal_output_color_bytes":ow*oh*COLOR[fmt],
                 "aspect_requires_independent_evidence":True,"draw_authorized":False,
                 "display_mode_verified":False}

def hypotheses(source,fmt):
    """Both geometry choices stay explicitly unresolved until aspect evidence."""
    return [geometry(source,fmt,a)[1] for a in ASPECTS]

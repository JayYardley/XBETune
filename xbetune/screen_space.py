"""Physical display, camera and screen-coordinate geometry.

All geometry is conditional on explicit source/target display assumptions.
No static rectangle, matrix or coordinate prediction verifies a retail path.
"""
import math
from fractions import Fraction
from .viewport_mapping import _rect, project, unproject

MAX_ROWS=128

def _size(size):
    if len(size)!=2 or any(type(v)!=int or not 0<v<=8192 for v in size):
        raise ValueError("Invalid raster size")
    return tuple(size)

def _aspect(value):
    if isinstance(value,bool) or not math.isfinite(value) or not 0<value<=16:
        raise ValueError("Invalid display aspect")
    return float(value)

def viewport_aspect(canvas,rect,display_aspect):
    """Use displayed pixel shape, not raw framebuffer width/height.

    display_aspect describes the full raster's displayed shape. Cropping,
    overscan and a separate intermediate composite need separate evidence.
    """
    cw,ch=_size(canvas)
    x,y,w,h=_rect(rect)
    if x+w>cw or y+h>ch:
        raise ValueError("Viewport exceeds raster")
    par=_aspect(display_aspect)*ch/cw
    return w/h*par

def fov_pair(angle,aspect,axis):
    """Radians, explicit orientation; no guessing from a numeric literal."""
    a=_aspect(aspect)
    if not math.isfinite(angle) or not 0<angle<math.pi:
        raise ValueError("Invalid FOV")
    if axis=="vertical":
        return 2*math.atan(math.tan(angle/2)*a),angle
    if axis=="horizontal":
        return angle,2*math.atan(math.tan(angle/2)/a)
    raise ValueError("FOV orientation unresolved")

def horplus(angle,old_aspect,new_aspect,axis):
    """Preserve original vertical coverage. Return both FOVs.

    For a vertical-FOV builder its input stays identical; only an explicitly
    horizontal-FOV input would need the returned horizontal angle instead.
    """
    _,v=fov_pair(angle,old_aspect,axis)
    return fov_pair(v,new_aspect,"vertical")

def map_screen(source,target,point):
    """Forward/inverse viewport mapping, not a HUD anchoring policy."""
    return project(target,*unproject(source,*point))

def map_hud(source_canvas,target_canvas,source_dar,target_dar,point,anchor):
    """Preserve physical shape via height-relative scale and explicit anchor.

    Anchor is (0, 0) top-left, (.5, .5) center or (1, 1) bottom-right.
    This models a known HUD coordinate system, not an auto-discovered one.
    """
    sw,sh=_size(source_canvas);tw,th=_size(target_canvas)
    sa,ta=_aspect(source_dar),_aspect(target_dar)
    if len(point)!=2 or not all(math.isfinite(v) for v in point):
        raise ValueError("Invalid point")
    if len(anchor)!=2 or not all(math.isfinite(v) and 0<=v<=1 for v in anchor):
        raise ValueError("Invalid anchor")
    ax,ay=anchor;px,py=point
    sx=(th/sh)*(sa*sh/sw)/(ta*th/tw)
    sy=th/sh
    return ax*tw+(px-ax*sw)*sx,ay*th+(py-ay*sh)*sy

def _hypotheses(canvas,rect):
    # A render size does not tell us the output mode. These alternatives
    # are explicitly hypothetical, even for a nominal HD-sized raster.
    return [{"display_aspect":float(dar),
             "pixel_aspect":float(dar*Fraction(canvas[1],canvas[0])),
             "viewport_aspect":viewport_aspect(canvas,rect,float(dar))}
            for dar in (Fraction(4,3),Fraction(16,9))]

def inspect(res,layouts=()):
    """Record linked raster/viewport hypotheses and mode-specific shapes."""
    sizes=sorted({(f.data.get("width"),f.data.get("height")) for f in res.findings
                  if f.category=="resolution_setup" and f.data.get("linked")
                  and all(type(f.data.get(k))==int and 0<f.data[k]<=8192
                          for k in ("width","height"))})
    rows=[];truncated=False
    def add(canvas,rect,kind,identity):
        nonlocal truncated
        if len(rows)>=MAX_ROWS:
            truncated=True
            return
        try:
            hypotheses=_hypotheses(canvas,rect)
        except ValueError:
            return
        rows.append({"canvas":list(canvas),"viewport":list(rect),"kind":kind,
                     "identity":identity,"display_hypotheses":hypotheses,
                     "active_mode_verified":False,"pixel_aspect_verified":False,
                     "center":list(project(rect,0,0)),"patch_eligible":False})
    for f in res.findings:
        if f.category!="viewport_setup" or not f.data.get("linked"):
            continue
        origin=f.data.get("origin")
        # Unknown origin is not equivalent to zero.
        if not isinstance(origin,(list,tuple)) or len(origin)!=2:
            continue
        rect=(*origin,f.data.get("width"),f.data.get("height"))
        for canvas in sizes:
            add(canvas,rect,"linked_viewport",f.id)
            if truncated:break
        if truncated:break
    for row in layouts:
        if truncated:break
        for group in row["layouts"]:
            for i,rect in enumerate(group["viewports"]):
                add(row["canvas"],rect,"mode_layout",
                    {"record_va":group["record_va"],"view_index":i,
                     "view_count":len(group["viewports"])})
                if truncated:break
            if truncated:break
    return {"schema":"xbetune-screen-space-v1","hypotheses":rows,
            "linked_rasters":[list(v) for v in sizes],"truncated":truncated,
            "runtime_verified":False}

def automatic_ratio_blocker(findings,backbuffer=None,viewport=None):
    """Do not use full-output DAR as every camera's aspect when ambiguous.

    This holds only the automatic projection edit, not the other patch
    strategies or manually reviewed experiments.
    """
    if viewport and backbuffer and tuple(viewport)!=tuple(backbuffer):
        return "Target viewport differs from output raster; camera mapping is unresolved."
    if any(f.category=="viewport_layout_table" for f in findings):
        return "Multiple viewport layouts require independent camera aspect and input mapping."
    if any(f.category=="screen_framing" for f in findings):
        return "Inset/framing evidence requires a verified active viewport and display mapping."
    if any(f.category=="computed_camera_ratio" for f in findings):
        return "Computed camera path present; independent projection and mode coverage unresolved."
    for f in findings:
        if f.category=="viewport_setup" and f.data.get("linked"):
            origin=f.data.get("origin")
            if isinstance(origin,(list,tuple)) and len(origin)==2 and any(origin):
                return "Nonzero viewport origin requires coherent projection and inverse mapping."
    return ""

def compare_ui_alignment(source_canvas,target_canvas,sprite_rect,reference_rect,*,tolerance_px=2.0):
    """Single-frame diagnostic of independently scaled co-located layers.

    Rectangles are in target screenshot pixels. The operator supplies an
    expected common center; no image recognition or patch authority.
    Test whether the misplaced sprite's current center, treated as a
    source-canvas coordinate, maps to the reference center. Size is separate
    and only a prediction. Center-origin, letterbox, anchor and texture
    transforms are unknown. Never treat a match as proof of a code site.
    """
    sw,sh=_size(source_canvas);tw,th=_size(target_canvas)
    if isinstance(tolerance_px,bool) or not math.isfinite(tolerance_px) or not 0<=tolerance_px<=16:
        raise ValueError("Invalid screenshot tolerance")
    x,y,w,h=_rect(sprite_rect);rx,ry,rw,rh=_rect(reference_rect)
    if min(w,h,rw,rh)<=0 or min(x,y,rx,ry)<0 or x+w>tw or y+h>th or rx+rw>tw or ry+rh>th:
        raise ValueError("Invalid target screenshot rectangles")
    a=(x+w/2,y+h/2);b=(rx+rw/2,ry+rh/2)
    sx,sy=tw/sw,th/sh
    mapped=(a[0]*sx,a[1]*sy)
    original_error=math.hypot(a[0]-b[0],a[1]-b[1])
    mapped_error=math.hypot(mapped[0]-b[0],mapped[1]-b[1])
    compatible=(sx!=1 or sy!=1) and original_error>tolerance_px and mapped_error<=tolerance_px
    return {"source_canvas":[sw,sh],"target_canvas":[tw,th],"scale":[sx,sy],
            "sprite_center":list(a),"reference_center":list(b),
            "mapped_center":list(mapped),"original_error_px":original_error,"mapped_error_px":mapped_error,
            "compatible_with_unscaled_position":compatible,
            "sprite_aspect":w/h,"reference_aspect":rw/rh,
            "canvas_scaled_sprite_size":[w*sx,h*sy],
            "square_pixel_height_scaled_size":[w*sy,h*sy],
            "patch_eligible":False,"runtime_coordinate_source_verified":False,
            "note":"Geometric lead only. Compare matched original and target screenshots; preserve position, pivot, and size/aspect as independent policies."}

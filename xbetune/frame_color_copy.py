"""Reviewed full SD backbuffer color copy before original presentation.

CopyRects is void. A return and nonbusy observation are not pixel proof.
Never replay game geometry or copy depth; original scene depth is untouched.
"""
import struct
from .runtime_graphics import u32,_rel32
from .patch import PatchError
from .display_compatibility import COLOR

APIS={"backbuffer":("D3DDevice_GetBackBuffer2",1),
      "describe":("D3DSurface_GetDesc",2),"copy":("D3DDevice_CopyRects",5)}
STATUS,TOTAL,SOURCE_DESC,DEST_DESC=0,4,8,36
SIZE=64
RESULTS={0:"not_attempted",1:"backbuffer_identity_mismatch",2:"surface_layout_mismatch",
         3:"copy_returned_busy",4:"copy_returned_nonbusy",5:"source_busy_before_copy",6:"sd_viewport_mismatch"}

def emit(c,state,apis,cfg,view,texture,depth,*,region=None,viewport=None):
    w,h=cfg["dimensions"];fmt=cfg["color_format"];minimum=w*h*COLOR[fmt]
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def push(v):c.emit(b"\x68"+u32(v))
    def pushmem(k):c.emit(b"\xff\x35"+u32(k))
    def call(k):c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis[k]))
    def je(k):c.jump(b"\x0f\x84",k)
    def jne(k):c.jump(b"\x0f\x85",k)
    def jump(k):c.jump(b"\xe9",k)
    def cmp(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    # Keep TOTAL cumulative; descriptors/status belong to this attempt.
    put(STATUS,1)
    for k in range(SOURCE_DESC,SIZE,4):put(k,0)
    push(0);call("backbuffer");c.emit(b"\x89\xc6")
    call("get_target");c.emit(b"\x89\xc7\x31\xdb\x85\xf6");je("fc_target_release")
    c.emit(b"\x39\xfe");jne("fc_target_release")
    for v in (view,texture,depth):
        c.emit(b"\x3b\x35"+u32(v));je("fc_target_release")
    c.emit(b"\xbb\x01\x00\x00\x00")
    c.label("fc_target_release")
    c.emit(b"\x85\xff");je("fc_target_done");c.emit(b"\x57");call("release")
    c.label("fc_target_done")
    c.emit(b"\x85\xdb");je("fc_release")
    if region is not None:
        if viewport is None:raise PatchError("Region copy needs viewport verification")
        put(STATUS,6)
        for i in range(6):c.emit(b"\xc7\x05"+u32(viewport+4*i)+u32(0xffffffff))
        push(viewport);call("get_viewport")
        for i,v in enumerate((0,0,w,h,0,0x3f800000)):
            c.emit(b"\x81\x3d"+u32(viewport+4*i)+u32(v));jne("fc_release")
    put(STATUS,2)
    for k in range(SOURCE_DESC,SIZE,4):put(k,0xffffffff)
    push(state+SOURCE_DESC);c.emit(b"\x56");call("describe")
    push(state+DEST_DESC);pushmem(view);call("describe")
    for desc in (SOURCE_DESC,DEST_DESC):
        sw,sh=(1280,720) if region is not None and desc==SOURCE_DESC else (w,h)
        for i,v in ((0,fmt),(1,1),(4,0x11),(5,sw),(6,sh)):
            cmp(desc+4*i,v);jne("fc_release")
        cmp(desc+12,sw*sh*COLOR[fmt]);c.jump(b"\x0f\x82","fc_release")
        cmp(desc+12,16*1024*1024);c.jump(b"\x0f\x87","fc_release")
    # Do not start a copy with observed pending GPU work after an idle wait.
    put(STATUS,5);call("idle");call("busy");c.emit(b"\x84\xc0");jne("fc_end")
    # Entire matching surfaces use null arrays/count zero. For a region,
    # the verified origin-zero viewport starts with two zero dwords;
    # reuse those as a read-only destination POINT, without extra storage.
    if region is not None:
        for i,v in enumerate((0,0,w,h)):c.emit(b"\xc7\x05"+u32(region+4*i)+u32(v))
    push(viewport if region is not None else 0);pushmem(view);push(1 if region is not None else 0);push(region or 0);c.emit(b"\x56");call("copy")
    c.emit(b"\xff\x05"+a(TOTAL));put(STATUS,3)
    call("idle");call("busy");c.emit(b"\x84\xc0");jne("fc_end")
    put(STATUS,4)
    c.label("fc_release");c.emit(b"\x85\xf6");je("fc_end");c.emit(b"\x56");call("release")
    # If busy after the wait, keep the acquired source ref until restart.
    c.label("fc_end")

def summarize(raw,cfg):
    if len(raw)!=SIZE:raise PatchError("Incomplete frame copy evidence")
    status,total=struct.unpack_from("<2I",raw)
    descs=[struct.unpack_from("<7I",raw,k) for k in (SOURCE_DESC,DEST_DESC)]
    w,h=cfg["dimensions"];fmt=cfg["color_format"];minimum=w*h*COLOR[fmt]
    def valid(d,i):
        sw,sh=(1280,720) if cfg.get("hd_region") is True and i==0 else (w,h)
        return d[0]==fmt and d[1]==1 and sw*sh*COLOR[fmt]<=d[3]<=16*1024*1024 and d[4:]==(0x11,sw,sh)
    matched=all(valid(d,i) for i,d in enumerate(descs))
    if (status not in RESULTS or total>3 or (status==0 and (total or any(any(d) for d in descs)))
        or (status in (1,6) and any(any(d) for d in descs)) or (status==6 and cfg.get("hd_region") is not True)
        or (status==2 and matched)
        or (status in (3,4) and (not total or not matched))
        or (status==5 and not matched)):
        raise PatchError("Inconsistent frame copy evidence")
    return {"frame_copy_status":RESULTS[status],"full_surface_copy_calls_returned":total,
            "matching_surface_layouts":status in (3,4,5),
            "source_dimensions":[1280,720] if cfg.get("hd_region") is True else [w,h],
            "copied_region_dimensions":[w,h],"game_geometry_replayed":False,
            "depth_copied":False,"full_frame_pixels_verified":False}

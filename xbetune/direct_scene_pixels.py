"""Bounded read-only pixel evidence for the private offscreen compositor.

The Xbox LockRect ABI is void. Never dereference a returned pointer in the
guest. Retain the private destination after any lock attempt until restart;
a matching unlock contract is not established. Host reads use the monitor's
confirmed readable mappings and exact reconstructed probe scope.
"""
import struct
from .runtime_graphics import u32,_rel32
from .patch import PatchError

APIS={"describe":("D3DSurface_GetDesc",2),"lock":("D3DSurface_LockRect",4)}
STATUS=496
DESC=500
PITCH=528
BITS=532
SIZE=536
MAX_BYTES=16*1024*1024
FORMATS={0x11:2,0x12:4,0x1e:4}
# Away from filtered edges. Center and four interior corners plus both
# pillarboxes, at several heights. Fixed sample count; no image dump.
INSIDE=((160+16,16),(640,16),(1120-17,16),(176,360),(640,360),(1103,360),
        (176,703),(640,703),(1103,703))
OUTSIDE=tuple((x,y) for y in (16,180,360,540,703) for x in (16,80,1199,1263))
POINTS=INSIDE+OUTSIDE

def emit(c,state,apis,cfg,dest):
    def a(k):return u32(state+k)
    def put(k,v):c.emit(b"\xc7\x05"+a(k)+u32(v))
    def push(v):c.emit(b"\x68"+u32(v))
    def pushmem(k):c.emit(b"\xff\x35"+a(k))
    def call(k):c.emit(b"\xe8"+_rel32(c.va+len(c.data),apis[k]))
    def cmp(k,v):c.emit(b"\x81\x3d"+a(k)+u32(v))
    def jne(k):c.jump(b"\x0f\x85",k)
    bpp=FORMATS[cfg["color_format"]]
    for i in range(7):put(DESC+4*i,0xffffffff)
    push(state+DESC);pushmem(dest);call("describe")
    put(STATUS,1)
    for i,v in ((0,cfg["color_format"]),(1,1),(4,0x11),(5,1280),(6,720)):
        cmp(DESC+4*i,v);jne("pixel_end")
    # Size must be a plausible bounded byte count. The host additionally
    # checks pitch * height, alignment, address range and mapped reads.
    cmp(DESC+12,1280*720*bpp);c.jump(b"\x0f\x82","pixel_end")
    cmp(DESC+12,MAX_BYTES);c.jump(b"\x0f\x87","pixel_end")
    put(PITCH,0);put(BITS,0)
    put(STATUS,2)
    # Xbox READONLY = 0x80, whole private surface, no TILED/NOFLUSH.
    for v in (0x80,0,state+PITCH):push(v)
    pushmem(dest);call("lock")
    c.label("pixel_end")

def layout(raw,cfg):
    if len(raw)!=SIZE:raise PatchError("Incomplete pixel readback state")
    status=struct.unpack_from("<I",raw,STATUS)[0]
    desc=struct.unpack_from("<7I",raw,DESC)
    pitch,bits=struct.unpack_from("<2I",raw,PITCH)
    if status not in (0,1,2) or (status==0 and (any(desc) or pitch or bits)) or (status==1 and (pitch or bits)):
        raise PatchError("Invalid pixel readback status")
    if status!=2:return None
    fmt,kind,usage,size,ms,w,h=desc;bpp=FORMATS.get(cfg["color_format"])
    if (not bpp or fmt!=cfg["color_format"] or kind!=1 or ms!=0x11 or (w,h)!=(1280,720)
        or not 1280*bpp<=pitch<=16384 or pitch%bpp or not pitch*720<=size<=MAX_BYTES
        or not 0x10000<=bits<0x80000000 or bits%bpp or bits+size>0x80000000):
        return None
    return bits,pitch,size,bpp

def rgb(raw,fmt):
    if fmt==0x11:
        v=struct.unpack("<H",raw)[0]
        return ((v>>11&31)*255//31,(v>>5&63)*255//63,(v&31)*255//31)
    if fmt in (0x12,0x1e):
        v=struct.unpack("<I",raw)[0];return (v>>16&255,v>>8&255,v&255)
    raise PatchError("Unsupported pixel format")

def sample(raw,cfg,read,*,excluded=()):
    desc=layout(raw,cfg)
    if desc is None:return {"pixel_readback_status":"layout_unavailable","sample_count":0,"sampled_pattern_matched":None,"pixels_verified":False}
    bits,pitch,size,bpp=desc
    if any(bits<end and start<bits+size for start,end in excluded):
        raise PatchError("Locked private surface overlaps a loaded executable section")
    fmt=cfg["color_format"];samples=[]
    for x,y in POINTS:
        addr=bits+y*pitch+x*bpp
        if not bits<=addr<=bits+size-bpp:raise PatchError("Pixel coordinate outside described storage")
        data=read(addr,bpp)
        if len(data)!=bpp:raise PatchError("Incomplete pixel sample")
        samples.append(rgb(data,fmt))
    # Compare RGB, not undefined X8 alpha. R5G6B5 quantization tolerance
    # is explicit; 32-bit permits only a small rounding difference.
    tolerance=8 if bpp==2 else 2
    def matches(v,target):return all(abs(a-b)<=tolerance for a,b in zip(v,target))
    inside=sum(matches(v,(64,128,192)) for v in samples[:len(INSIDE)])
    outside=sum(matches(v,(0,0,0)) for v in samples[len(INSIDE):])
    return {"pixel_readback_status":"sampled","sample_count":len(samples),
            "interior_samples_matched":inside,"interior_samples_total":len(INSIDE),
            "border_samples_matched":outside,"border_samples_total":len(OUTSIDE),
            "sampled_pattern_matched":inside==len(INSIDE) and outside==len(OUTSIDE),
            "pixels_verified":False,"full_frame_verified":False,
            "sampled_color_tolerance":tolerance,"readback_format":fmt,
            "readback_pitch_bytes":pitch}

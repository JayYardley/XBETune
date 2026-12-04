import struct
import pytest
from xbetune import direct_scene_pixels as P
from xbetune.patch import PatchError

def state(fmt=0x12,*,pitch=None,bits=0x1000000,size=None,kind=1,ms=0x11):
    bpp=P.FORMATS[fmt];pitch=1280*bpp if pitch is None else pitch
    size=pitch*720 if size is None else size
    b=bytearray(P.SIZE);struct.pack_into("<I7I2I",b,P.STATUS,2,fmt,kind,0,size,ms,1280,720,pitch,bits)
    return b,{"color_format":fmt}

@pytest.mark.parametrize("fmt",[0x11,0x12,0x1e])
def test_padded_pitch_and_color_formats(fmt):
    b,cfg=state(fmt,pitch=1280*P.FORMATS[fmt]+128)
    base,pitch,size,bpp=P.layout(b,cfg);calls=[]
    def read(va,n):
        y,x=divmod(va-base,pitch);x//=bpp
        calls.append((x,y));assert n==bpp
        v=(x,y) in P.INSIDE
        return struct.pack("<H",0x4417 if v else 0) if bpp==2 else struct.pack("<I",0x004080c0 if v else 0)
    # nearest RGB565 encoding of (64,128,192): 8,32,23.
    result=P.sample(b,cfg,read)
    assert calls==list(P.POINTS) and result["sampled_pattern_matched"]
    assert not result["full_frame_verified"] and not result["pixels_verified"]

@pytest.mark.parametrize("kw",[{"bits":0},{"bits":0x7ffff000},{"bits":0x1000001},{"pitch":1},{"pitch":0xffffffff},{"size":4},{"size":P.MAX_BYTES+1},{"kind":4},{"ms":0x1021}])
def test_reject_invalid_layout_before_reads(kw):
    b,cfg=state(**{**{"size":1280*720*4},**kw})
    def read(*a):pytest.fail("invalid layout must not read")
    assert P.sample(b,cfg,read)["sample_count"]==0

def test_border_or_interior_mismatch_and_exclusion():
    b,cfg=state()
    def black(va,n):return bytes(n)
    r=P.sample(b,cfg,black)
    assert r["interior_samples_matched"]==0 and r["border_samples_matched"]==20
    assert not r["sampled_pattern_matched"]
    with pytest.raises(PatchError):P.sample(b,cfg,black,excluded=[(0x1000000,0x1000004)])
    with pytest.raises(PatchError):P.sample(b,cfg,lambda *a:b"")

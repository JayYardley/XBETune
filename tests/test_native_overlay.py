"""Execute the actual compiled i386 rasterizer against guarded guest RAM."""
import struct,shutil,sys
import pytest
from xbetune import runtime_payload_bundle as B,native_overlay as N

BASE=0x40000;RAM=0x80000;STACK=0x100000;STOP=0x110000

def emulator(entry):
    unicorn=pytest.importorskip("unicorn")
    from unicorn import x86_const as X
    if B.BUNDLE.is_file():code,ip=B.load(B.BUNDLE,entry,BASE,source=B.SOURCE)
    elif sys.platform.startswith("linux") and shutil.which("gcc"):
        code,ip,_=B.link(B.SOURCE,entry,BASE)
    else:pytest.skip("Native i386 bundle not available")
    u=unicorn.Uc(unicorn.UC_ARCH_X86,unicorn.UC_MODE_32)
    for addr,size in ((BASE,0x10000),(RAM,0x10000),(STACK,0x10000),(STOP,0x1000)):u.mem_map(addr,size)
    u.mem_write(BASE,code)
    def call(*args):
        sp=STACK+0xff00
        u.mem_write(sp,struct.pack("<"+"I"*(1+len(args)),STOP,*args))
        u.reg_write(X.UC_X86_REG_ESP,sp)
        u.emu_start(ip,STOP,count=2000000)
        return u.reg_read(X.UC_X86_REG_EAX)
    return u,call

def test_native_selftest():
    u,call=emulator("xbt_native_overlay_selftest")
    assert call(RAM,4096,RAM+0x2000)==1
    assert struct.unpack("<I",u.mem_read(RAM+0x2000,4))[0]==144
    assert u.mem_read(RAM+8*128+16,2)==b"\x1f\xf8"

@pytest.mark.parametrize("fmt,bpp",[(0x11,2),(0x12,4),(0x1e,4)])
def test_marker_exact_bounds_and_alpha(fmt,bpp):
    u,call=emulator("xbt_native_overlay")
    w,h,pitch=64,40,64*bpp+16
    size=pitch*h;surface=RAM+0x6000;metrics=RAM+0x6100
    u.mem_write(RAM,b"\x5a"*(size+16))
    u.mem_write(surface,struct.pack("<7I",RAM,size,w,h,pitch,fmt,7))
    u.mem_write(metrics,struct.pack("<31I",1,*([0]*30)))
    assert call(surface,metrics)==1
    result=bytes(u.mem_read(RAM,size+16));expected=bytearray(b"\x5a"*(size+16))
    for y in range(8,20):
        for x in range(8,20):
            off=y*pitch+x*bpp
            expected[off:off+(2 if bpp==2 else 3)]=b"\x1f\xf8" if bpp==2 else b"\xff\x00\xff"
    assert result==bytes(expected)
    # Insufficient capacity, unsupported flags/format and undersized pitch.
    for desc in ((RAM,size-1,w,h,pitch,fmt,7),(RAM,size,w,h,pitch,fmt,0),(RAM,size,w,h,pitch,0x06,7),(RAM,size,w,h,1,fmt,7)):
        u.mem_write(surface,struct.pack("<7I",*desc));assert call(surface,metrics)==0
        assert bytes(u.mem_read(RAM,size+16))==result

def test_advanced_glyph_and_history():
    u,call=emulator("xbt_native_overlay")
    w,h,pitch=128,80,256;size=pitch*h;surface=RAM+0x6000;metrics=RAM+0x6100
    u.mem_write(RAM,b"\x5a"*(size+16))
    u.mem_write(surface,struct.pack("<7I",RAM,size,w,h,pitch,0x11,7))
    u.mem_write(metrics,struct.pack("<31I",3,60,24,64,21,16,0,*([12]*24)))
    assert call(surface,metrics)==1
    assert bytes(u.mem_read(RAM+8*pitch+24*2,2))!=b"\x5a\x5a" # X glyph
    assert bytes(u.mem_read(RAM+8*pitch+8*2,2))==b"\x1f\xf8"
    assert bytes(u.mem_read(RAM+size,16))==b"\x5a"*16

def test_decode_separates_scratch_from_visible():
    r=N.decode(struct.pack("<4I",10,2,1,144))
    assert r["selftest_passed"] and not r["visible_pixels_verified"]


def test_tv_action_safe_margin():
    u,call=emulator("xbt_native_overlay")
    fb=0x200000;w,h,pitch=640,480,1280;size=pitch*h
    u.mem_map(fb,(size+4095)&~4095)
    u.mem_write(fb,b"\x5a"*size)
    u.mem_write(RAM,struct.pack("<7I",fb,size,w,h,pitch,0x11,7))
    u.mem_write(RAM+0x100,struct.pack("<31I",1,*([0]*30)))
    assert call(RAM,RAM+0x100)==1
    assert bytes(u.mem_read(fb+24*pitch+32*2,2))==b"\x1f\xf8"
    assert bytes(u.mem_read(fb+16*pitch+16*2,2))==b"\x5a\x5a"

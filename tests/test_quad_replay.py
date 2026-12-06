import struct
import pytest
from xbetune.quad_replay import replay,coverage
def bits(x):return struct.unpack("<I",struct.pack("<f",x))[0]
def make(last_x,*,fix=False):
    start=0x1000;code=bytearray()
    # Seed width through EAX, but reload an original width stack slot for
    # the final corner. The corrected model updates that slot at entry.
    if fix:code+=b"\xc7\x44\x24\x1c"+struct.pack("<I",bits(1280))
    for i,(x,y) in enumerate(((0,0),(1280,0),(0,720),(last_x,720))):
        for j,v in enumerate((x,y,1,1,0,0,0)):
            off=0x100+i*28+j*4
            if i==3 and j==0:
                code+=b"\x8b\x44\x24\x1c\x89\x84\x24"+struct.pack("<i",off)
            else:code+=b"\xc7\x84\x24"+struct.pack("<iI",off,bits(v))
    code+=b"\x6a\x1c\x8d\x84\x24\x04\x01\x00\x00\x50\x6a\x04\x6a\x06"
    call=start+len(code);code+=b"\xe8\x00\x00\x00\x00"
    return replay(lambda va,n:bytes(code[va-start:va-start+n]) if va>=start else None,start,call,stack_words={0x1c:bits(last_x)})
def test_fourth_corner_replayed_not_inferred():
    old=make(640);new=make(640,fix=True)
    assert old["xy"]==[[0,0],[1280,0],[0,720],[640,720]]
    assert coverage(old,old,(1280,720))["incomplete_corner_indices"]==[3]
    result=coverage(old,new,(1280,720))
    assert result["cpu_geometry_check_passed"] and not result["runtime_verified"]
    assert not result["patch_eligible"]
def test_reject_unknown_reads_and_loops():
    with pytest.raises(ValueError,match="Unknown stack word"):
        replay(lambda a,n:b"\x8b\x44\x24\x1c"[:n],0x1000,0x2000,stack_words={})
    with pytest.raises(ValueError,match="Loop"):
        replay(lambda a,n:b"\xe9\xfb\xff\xff\xff"[:n],0x1000,0x2000,stack_words={})

import struct
import pytest
from types import SimpleNamespace as N
from xbetune import viewport_mapping as V

def test_forward_inverse_and_reticle_center():
    original=(32,16,576,448);target=(0,0,640,480)
    assert V.project(original,0,0)==V.project(target,0,0)==(320,240)
    assert V.project((32,16,640,480),0,0)==(352,256)
    for rect in (original,target,(320,16,284,220)):
        for nx,ny in ((0,0),(-1,1),(.5,-.75)):
            assert V.unproject(rect,*V.project(rect,nx,ny))==pytest.approx((nx,ny))
    assert V.remap(original,target,320,240)==(320,240)
    assert V.unproject(original,352,256)!=V.unproject(target,352,256)
    with pytest.raises(ValueError):V.project((0,0,0,480),0,0)

def test_pointer_layout_lead_preserves_split_screen():
    mem=bytearray(1024);base=0x20000;table=base+512
    groups=[[(20,10,600,460)],[(20,10,600,225),(20,245,600,225)],[(20,10,295,225),(325,10,295,225),(20,245,295,225),(325,245,295,225)]]
    ptrs=[base,base+64,base+160]
    for p,group in zip(ptrs,groups):
        for i,rect in enumerate(group):struct.pack_into("<4I3f",mem,p-base+i*28,*rect,0,1,.9)
    struct.pack_into("<3I",mem,512,*ptrs)
    def read(va,n):
        return bytes(mem[va-base:va-base+n]) if base<=va and va+n<=base+len(mem) else None
    ins=[(0x11000,6,"mov","ecx, dword ptr [0x20200]"),(0x11006,7,"mov","ecx, dword ptr [edi*4 + 0x201fc]")]
    res=N(xbe=N(read_va=read),findings=[N(category="resolution_setup",data={"linked":"Reset","width":640,"height":480})],
          disasm_function=lambda va:ins)
    r={"function_va":0x11000,"ratio_va":0x11020,"source_register":"ecx","source_fields":[8,12]}
    row=V.inspect(res,[r])["layouts"][0]
    assert row["stale_origin_center_error"]==[20,10]
    assert row["split_screen_layouts_present"] and not row["removal_eligible"]
    assert len(row["layouts"][2]["viewports"])==4
    struct.pack_into("<I",mem,160+28,21) # overlap second rectangle with first
    assert V.inspect(res,[r])["layouts"]==[]

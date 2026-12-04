import struct
from types import SimpleNamespace as S
import pytest
from xbetune import direct_scene_probe as D
from xbetune.patch import PatchError

CFG={"dimensions":[640,480],"color_format":0x12,"depth_format":0x2e,"nominal_pixel_bytes":640*480*8}

def test_configuration_is_source_based_not_hd():
    x=S(sha256=lambda:"a"*64)
    r=S(xbe=x,findings=[S(category="resolution_setup",data={"linked":True,"width":640,"height":480,
        "fields":{"BackBufferFormat":6,"EnableAutoDepthStencil":1,"AutoDepthStencilFormat":0x2a}})])
    assert D.configuration(x,r)==CFG
    r.findings[0].data["width"]=720
    assert D.configuration(x,r)["dimensions"]==[720,480]
    r.findings[0].data["fields"]["EnableAutoDepthStencil"]=0
    assert D.configuration(x,r)["depth_format"] is None
    r.findings[0].data["height"]=720
    with pytest.raises(PatchError):D.configuration(x,r)

def test_summary_never_exports_pointers_or_claims_reclamation():
    raw=struct.pack("<12I",2,0,0,0,0,0,7,7,0,1,0,0)
    v=D.summarize(raw,CFG)
    assert v["release_calls_returned"]==3 and v["complete"]
    assert not v["actual_physical_bytes_verified"] and not v["resource_reclamation_verified"]
    assert not v["hd_output_verified"] and not v["render_target_changed"]
    with pytest.raises(PatchError):D.summarize(struct.pack("<12I",2,0,0,0xdeadbeef,0,0,7,7,0,1,0,0),CFG)
    assert D.summarize(bytes(D.SIZE),CFG)["status"]=="not_reached"

@pytest.mark.parametrize("failure,expected,releases",[
    (None,"allocated_and_release_calls_returned",[0x30000,0x20000,0x10000]),
    ("texture","texture_hresult_failure",[]),
    ("view","level_zero_null",[0x10000]),
    ("depth","depth_hresult_failure",[0x20000,0x10000]),
    ("alias","ambiguous_handle_identity",[0x10000]),
])
def test_guest_one_shot_cleanup_and_original_context(failure,expected,releases):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp,stop=0x11000,0x12000,0x13000,0x18000,0x19000
    apis={"texture":0x12100,"view":0x12200,"depth":0x12300,"release":0x12400}
    em.mem_write(cave,D.blob(cave,target,state,apis,CFG))
    em.mem_write(target,b"\xc2\x04\x00")
    for k,va in apis.items():em.mem_write(va,b"\xc2"+struct.pack("<H",4*D.APIS[k][1]))
    calls=[];original=[]
    def hook(m,va,size,user):
        if va==target:
            original.append((m.reg_read(U.UC_X86_REG_EAX),m.reg_read(U.UC_X86_REG_ECX),m.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5))
            assert struct.unpack("<I",bytes(m.mem_read(m.reg_read(U.UC_X86_REG_ESP)+4,4)))[0]==flags
            return
        k=next((k for k,v in apis.items() if va==v),None)
        if k is None:return
        top=m.reg_read(U.UC_X86_REG_ESP);n=D.APIS[k][1]
        args=struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,4*n)))
        result=0
        if k=="texture":
            assert args==(640,480,1,1,0x12,0,state+D.TEX)
            if failure=="texture":result=0x80004005
            else:m.mem_write(args[-1],struct.pack("<I",0x10000))
        elif k=="view":
            assert args==(0x10000,0)
            result=0 if failure=="view" else 0x10000 if failure=="alias" else 0x20000
        elif k=="depth":
            assert args==(640,480,0x2e,state+D.DEPTH_PTR)
            if failure=="depth":result=0x80004005
            else:m.mem_write(args[-1],struct.pack("<I",0x30000))
        else:calls.append(args[0])
        m.reg_write(U.UC_X86_REG_EAX,result);m.reg_write(U.UC_X86_REG_ECX,0xdead)
        m.reg_write(U.UC_X86_REG_EFLAGS,0x246)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for flags in (1,0,0):
        em.mem_write(sp,struct.pack("<2I",stop,flags));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.reg_write(U.UC_X86_REG_EAX,0x12345678);em.reg_write(U.UC_X86_REG_ECX,0x87654321)
        em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,stop,count=4000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+8
    assert calls==releases
    assert original==[(0x12345678,0x87654321,0x203&0x8d5)]*3
    assert D.summarize(bytes(em.mem_read(state,D.SIZE)),CFG)["status"]==expected

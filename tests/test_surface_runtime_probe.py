import struct
import pytest
from xbetune import surface_runtime_probe as S
from xbetune.patch import PatchError

@pytest.mark.parametrize("kind",["binding","creation"])
def test_probe_preserves_original_stack_registers_and_tracks_changes(kind):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp=0x11000,0x12000,0x13000,0x18000
    em.mem_write(cave,S.blob(cave,target,state,kind))
    regs=(U.UC_X86_REG_EAX,U.UC_X86_REG_ECX,U.UC_X86_REG_EDX,U.UC_X86_REG_EBX,
          U.UC_X86_REG_EBP,U.UC_X86_REG_ESI,U.UC_X86_REG_EDI)
    first=(0xdeadbeef,0,0,0) if kind=="binding" else (640,480,6,0xdeadbeef)
    changed=(0xfeedface,0xabcdef,0,0) if kind=="binding" else (1280,720,6,0xdeadbeef)
    for args in (first,first,changed):
        stack=struct.pack("<5I",0x19000,*args)
        em.mem_write(sp,stack)
        for i,r in enumerate(regs):em.reg_write(r,100+i)
        em.reg_write(U.UC_X86_REG_ESP,sp);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,target,count=1000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp
        assert bytes(em.mem_read(sp,len(stack)))==stack
        assert [em.reg_read(r) for r in regs]==list(range(100,107))
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x203&0x8d5
    v=S.summarize(bytes(em.mem_read(state,S.SIZE)),kind)
    assert v["observed_requests"]==3 and v["argument_changes"]==1
    assert not v["coverage_incomplete"] and not v["actual_render_target_verified"]
    if kind=="binding":
        assert v["last_color_target_nonnull"] and v["last_depth_target_nonnull"]
        assert "last_requested_dimensions" not in v
    else:assert v["last_requested_dimensions"]==[1280,720]
    # No waiting or pointer dereference under contention.
    em.mem_write(state,struct.pack("<I",1))
    em.emu_start(cave,target,count=1000)
    em.mem_write(state,bytes(4))
    assert S.summarize(bytes(em.mem_read(state,S.SIZE)),kind)["coverage_incomplete"]

def test_sample_validation_and_unknowns():
    v=S.summarize(bytes(S.SIZE),"creation")
    assert not v["observed_requests"] and v["last_requested_dimensions"] is None
    with pytest.raises(PatchError):S.summarize(struct.pack("<8I",1,0,0,0,0,0,0,0),"binding")
    with pytest.raises(PatchError):S.summarize(struct.pack("<8I",0,1,2,0,0,0,0,0),"binding")
    v=S.summarize(struct.pack("<8I",0,1,0,0,99999,480,6,0),"creation")
    assert v["last_requested_dimensions"] is None
    samples=iter((bytes(S.SIZE),struct.pack("<8I",0,1,0,0,1,0,0,0)))
    with pytest.raises(PatchError,match="changed"):S.capture(lambda *_:next(samples),0x13000,"binding")

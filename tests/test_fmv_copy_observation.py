import struct
from types import SimpleNamespace as N
import pytest
from xbetune import fmv_copy_observation as F,surface_runtime_probe as S
from xbetune.patch import PatchError

def test_entry_observation_tail_jump_preserves_original_state():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp=0x11000,0x12000,0x13000,0x18000
    em.mem_write(cave,S.blob(cave,target,state,F.KIND))
    regs=(U.UC_X86_REG_EAX,U.UC_X86_REG_ECX,U.UC_X86_REG_EDX,U.UC_X86_REG_EBX,
          U.UC_X86_REG_EBP,U.UC_X86_REG_ESI,U.UC_X86_REG_EDI)
    # Deliberately unmapped pointer arguments: the wrapper must not read them.
    first=(0xdeadbeef,0xfeedface,2560,480,0,0,3)
    second=(0xdeadbeef,0xfeedface,1280,480,0,0,10)
    for args in (first,first,second):
        raw=struct.pack("<8I",0x19000,*args)
        em.mem_write(sp,raw)
        for i,r in enumerate(regs):em.reg_write(r,100+i)
        em.reg_write(U.UC_X86_REG_ESP,sp);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,target,count=1000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp
        assert bytes(em.mem_read(sp,len(raw)))==raw
        assert [em.reg_read(r) for r in regs]==list(range(100,107))
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x203&0x8d5
    v=S.summarize(bytes(em.mem_read(state,F.SIZE)),F.KIND)
    assert v["observed_requests"]==3 and v["argument_changes"]==1
    assert v["last_pitch_bytes"]==1280 and v["last_destination_height"]==480
    assert v["last_conversion_flags"]==10 and v["last_destination_nonnull"]
    assert not v["copy_completed_verified"] and not v["lock_success_verified"]
    em.mem_write(state,struct.pack("<I",1))
    em.emu_start(cave,target,count=1000)
    em.mem_write(state,bytes(4))
    assert F.summarize(bytes(em.mem_read(state,F.SIZE)))["coverage_incomplete"]

def test_signed_pitch_and_zero_observations():
    v=F.summarize(bytes(F.SIZE))
    assert v["last_pitch_bytes"] is None and v["last_destination_nonnull"] is None
    v=F.summarize(struct.pack("<8I",0,1,0,0,0xfffffb00,480,10,0))
    assert v["last_pitch_bytes"]==-1280 and not v["last_destination_nonnull"]
    assert S.clean({"mode":"surface_observation",**v}) is not None
    assert S.clean({"mode":"surface_observation",**v,"copy_completed_verified":True}) is None
    with pytest.raises(PatchError):F.summarize(struct.pack("<8I",0,0,0,0,1,0,0,0))
    with pytest.raises(PatchError):F.summarize(struct.pack("<8I",0,1,0,0,1,480,3,2))

def test_selection_requires_unique_complete_copy(monkeypatch):
    rows=[{"copy_call_va":0x20000}]
    monkeypatch.setattr(F.fmv_copy_flow,"inspect",lambda *a,**k:{"leads":rows,"truncated":False})
    assert F.sites(None,None)==[0x20000]
    rows.append({"copy_call_va":0x30000})
    assert F.sites(None,None)==[]
    rows.pop()
    assert F.sites(None,None,stopped=lambda:True)==[]

def test_supported_cleanup_is_not_guessed():
    res=N(funcs={1:N(name="_BinkCopyToBuffer@28",size=5)},disasm_function=lambda _: [(1,3,"ret","0x1c")])
    assert F.check_target(res,1)
    res.disasm_function=lambda _: [(1,1,"ret","")]
    assert F.check_target(res,1)
    res.disasm_function=lambda _: [(1,3,"ret","0x18")]
    assert not F.check_target(res,1)

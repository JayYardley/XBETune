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

def test_completed_creation_preserves_arguments_return_and_callee_flags():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp,stop=0x11000,0x12000,0x13000,0x18000,0x19000
    em.mem_write(cave,S.blob(cave,target,state,"creation_result"))
    em.mem_write(target,b"\xc2\x10\x00")
    args=(640,480,6,0xdeadbeef);hr=0
    def hook(m,address,size,user):
        if address==target:
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack("<4I",bytes(m.mem_read(top+4,16)))==args
            m.reg_write(U.UC_X86_REG_EAX,hr)
            m.reg_write(U.UC_X86_REG_ECX,0x1234)
            m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for args,hr in [((640,480,6,0xdeadbeef),0),((1280,720,6,0xdeadbeef),0x80004005)]:
        em.mem_write(sp,struct.pack("<5I",stop,*args))
        em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(cave,stop,count=2000)
        assert em.reg_read(U.UC_X86_REG_EAX)==hr
        assert em.reg_read(U.UC_X86_REG_ECX)==0x1234
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+20
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    v=S.summarize(bytes(em.mem_read(state,S.RESULT_SIZE)),"creation_result")
    assert v["completed_calls"]==2 and v["successful_hresult_returns"]==1
    assert v["failed_hresult_returns"]==1 and v["last_hresult"]==0x80004005
    assert v["last_successful_request_dimensions"]==[640,480]
    assert not v["output_resource_verified"] and not v["actual_render_target_verified"]
    assert S.clean({"mode":"surface_observation",**v}) is not None
    assert S.clean({"mode":"surface_observation",**v,"output_resource_verified":True}) is None
    assert S.clean({"mode":"surface_observation",**v,"failed_hresult_returns":0}) is None

def test_release_results_preserve_original_call_and_do_not_claim_memory_reclaimed():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp,stop=0x11000,0x12000,0x13000,0x18000,0x19000
    em.mem_write(cave,S.blob(cave,target,state,"release_result"))
    em.mem_write(target,b"\xc2\x04\x00")
    rc=0
    def hook(m,address,size,user):
        if address==target:
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack("<I",bytes(m.mem_read(top+4,4)))[0]==0xdeadbeef
            m.reg_write(U.UC_X86_REG_EAX,rc)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for rc in (2,1,0):
        em.mem_write(sp,struct.pack("<2I",stop,0xdeadbeef))
        em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(cave,stop,count=1000)
        assert em.reg_read(U.UC_X86_REG_EAX)==rc
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+8
    v=S.summarize(bytes(em.mem_read(state,S.SIZE)),"release_result")
    assert v["completed_release_calls"]==3 and v["zero_reference_count_returns"]==1
    assert v["last_reference_count"]==0 and not v["resource_identity_matched"]
    assert not v["physical_memory_reclaimed_verified"]
    assert S.clean({"mode":"surface_observation",**v}) is not None
    assert S.clean({"mode":"surface_observation",**v,"physical_memory_reclaimed_verified":True}) is None


def test_fmv_texture_creation_seven_argument_abi():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,target,state,sp,stop=0x11000,0x12000,0x13000,0x18000,0x19000
    em.mem_write(cave,S.blob(cave,target,state,"fmv_texture_result"))
    em.mem_write(target,b"\xc2\x1c\x00")
    args=(640,480,1,0,0x1e,0,0xdeadbeef);hr=0
    def hook(m,address,size,user):
        if address==target:
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack("<7I",bytes(m.mem_read(top+4,28)))==args
            m.reg_write(U.UC_X86_REG_EAX,hr)
            m.reg_write(U.UC_X86_REG_ECX,0x1234)
            m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for args,hr in [((640,480,1,0,0x1e,0,0xdeadbeef),0),
                    ((1280,720,1,0,0x11,0,0xdeadbeef),0x80004005)]:
        em.mem_write(sp,struct.pack("<8I",stop,*args))
        em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(cave,stop,count=2000)
        assert em.reg_read(U.UC_X86_REG_EAX)==hr
        assert em.reg_read(U.UC_X86_REG_ECX)==0x1234
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+32
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    v=S.summarize(bytes(em.mem_read(state,S.RESULT_SIZE)),"fmv_texture_result")
    assert v["surface_kind"]=="fmv_texture_result"
    assert v["last_successful_request_dimensions"]==[640,480]
    assert v["last_successful_request_format"]==0x1e
    assert v["failed_hresult_returns"]==1 and not v["output_resource_verified"]
    assert S.clean({"mode":"surface_observation",**v}) is not None

def test_fmv_site_selection_requires_unique_complete_link(monkeypatch):
    from xbetune import fmv_selector,fmv_copy_flow,fmv_resource_link
    monkeypatch.setattr(fmv_selector,"inspect",lambda *a,**k:{"truncated":False})
    monkeypatch.setattr(fmv_copy_flow,"inspect",lambda *a,**k:{"truncated":False})
    rows=[{"creation_call_va":0x20000}]
    monkeypatch.setattr(fmv_resource_link,"inspect",lambda *a,**k:{"links":rows,"truncated":False})
    assert S.fmv_sites(None,None)==[0x20000]
    rows.append({"creation_call_va":0x20000})
    assert S.fmv_sites(None,None)==[]
    rows.pop()
    rows[0]["multiple_indexed_accessor_leads"]=True
    assert S.fmv_sites(None,None)==[]
    rows[0].clear();rows[0]["creation_call_va"]=0x20000
    monkeypatch.setattr(fmv_copy_flow,"inspect",lambda *a,**k:{"truncated":True})
    assert S.fmv_sites(None,None)==[]

def test_fmv_sample_clean_rejects_false_output_proof():
    v=S.summarize(struct.pack("<10I",0,1,1,0,640,480,0x11,0,1,0),"fmv_texture_result")
    assert v["last_successful_request_format"]==0x11
    assert S.clean({"mode":"surface_observation",**v,"output_resource_verified":True}) is None

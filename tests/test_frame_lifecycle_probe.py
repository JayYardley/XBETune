import struct
import pytest
from xbetune import frame_lifecycle_probe as F
from xbetune.patch import PatchError
from xbetune.xploder_adapter import shared_plan

ROWS=[[0x11000,0x20000,"Direct3D_CreateDevice"],[0x11010,0x20100,"D3DDevice_SetRenderTarget"],
      [0x11020,0x20200,"D3DDevice_Swap"],[0x11030,0x20300,"D3DDevice_Reset"],
      [0x11040,0x20400,"D3DDevice_Release"]]

def test_shared_payload_and_invalid_identities():
    code,hooks=F.payloads(0x13000,0x18000,ROWS)
    assert len(hooks)==5
    assert shared_plan([("frame-code","code",len(code)),("frame-state","data",F.size(5))])["capacity_bytes"]==32768
    for rows in (ROWS[::-1],ROWS+[ROWS[-1]],ROWS[:2]):
        with pytest.raises(PatchError):F.payloads(0x13000,0x18000,rows)

def test_live_guest_entries_across_frames_and_reset():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,state,sp,stop=0x13000,0x18000,0x28000,0x29000
    code,hooks=F.payloads(cave,state,ROWS);em.mem_write(cave,code)
    for _,t,name in ROWS:
        n=F.NAMES[name][1];em.mem_write(t,b"\xc2"+struct.pack("<H",n*4) if n else b"\xc3")
    def invoke(i):
        call,t,name=ROWS[i];stub=call+5+struct.unpack_from("<i",hooks[i][1],1)[0];n=F.NAMES[name][1]
        em.mem_write(sp,struct.pack("<I",stop)+bytes(n*4))
        em.reg_write(U.UC_X86_REG_ESP,sp);em.reg_write(U.UC_X86_REG_EAX,0x12345678)
        em.reg_write(U.UC_X86_REG_ECX,0x87654321);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(stub,stop,count=1000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4+n*4
        assert em.reg_read(U.UC_X86_REG_EAX)==0x12345678
        assert em.reg_read(U.UC_X86_REG_ECX)==0x87654321
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x203&0x8d5
    for i in (0,1,1,2,2,1,3,2,1,2,4):invoke(i)
    raw=bytes(em.mem_read(state,F.size(5)));v=F.summarize(raw,ROWS)
    assert v["entries"]==11 and v["bind_then_present_entries"]==2
    assert v["present_without_selected_bind_entries"]==2
    assert v["pending_bind_invalidations"]==1 and v["lifecycle_boundary_entries"]==3
    assert not v["completed_frames_verified"] and not v["persistent_redirection_authorized"]
    # Contended entry is passed through and invalidates aggregate conclusions.
    em.mem_write(state+F.LOCK,struct.pack("<I",1));invoke(2)
    em.mem_write(state+F.LOCK,bytes(4));invoke(1)
    v=F.summarize(bytes(em.mem_read(state,F.size(5))),ROWS)
    assert v["fault_flags"]==1 and v["entries"]==11 and v["bind_then_present_entries"] is None

def test_invalid_or_changing_sample():
    raw=bytes(F.size(5));assert F.summarize(raw,ROWS)["entries"]==0
    bad=bytearray(raw);struct.pack_into("<I",bad,F.PAIRED,1)
    with pytest.raises(PatchError):F.summarize(bad,ROWS)
    reads=iter((raw,bytes(bad)))
    with pytest.raises(PatchError):F.capture(lambda va,n:next(reads),0x18000,ROWS)


def test_guest_scale_arguments_observed_without_modification_and_reset():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    rows=ROWS+[[0x11050,0x20500,F.SCALE]]
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,state,sp,stop=0x13000,0x18000,0x28000,0x29000
    code,hooks=F.payloads(cave,state,rows);em.mem_write(cave,code)
    for _,t,name in rows:
        n=F.NAMES[name][1];em.mem_write(t,b"\xc2"+struct.pack("<H",n*4) if n else b"\xc3")
    def invoke(i,args):
        call,t,name=rows[i];stub=call+5+struct.unpack_from("<i",hooks[i][1],1)[0]
        em.mem_write(sp,struct.pack("<I",stop)+args)
        em.reg_write(U.UC_X86_REG_ESP,sp);em.reg_write(U.UC_X86_REG_EAX,0x12345678)
        em.emu_start(stub,stop,count=1000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4+len(args)
        assert em.reg_read(U.UC_X86_REG_EAX)==0x12345678
        assert bytes(em.mem_read(sp+4,len(args)))==args
    def snapshot():return F.summarize(bytes(em.mem_read(state,F.state_size(rows))),rows)
    invoke(5,struct.pack("<2f",.875,.75))
    v=snapshot()
    assert v["selected_entry_counts"]["scale"]==1 and v["last_requested_scale"]==[.875,.75]
    assert v["scale_request_since_boundary"] and F.clean(v)==v
    assert F.clean({**v,"effective_raster_verified":True}) is None
    invoke(3,bytes(4))
    v=snapshot()
    assert not v["scale_request_since_boundary"] and v["last_requested_scale"] is None
    invoke(5,struct.pack("<2I",0x7fc00000,0x3f800000))
    v=snapshot()
    assert v["scale_request_since_boundary"] and v["last_requested_scale"] is None and F.clean(v)==v

import struct
import pytest
from xbetune import visibility_query_probe as V
from xbetune.patch import PatchError
from xbetune.xploder_adapter import shared_plan

ROW=[0x11020,0x12000,7,0x19000,0x19008]
ROWS=[[0x11040,0x12100,"Direct3D_CreateDevice"],[0x11050,0x12200,"D3DDevice_Reset"]]

def test_budget_identity_and_report_sanitization():
    code,hooks=V.payloads(0x14000,0x18000,ROW,ROWS)
    assert len(hooks)==3
    assert shared_plan([("visibility-code","code",len(code)),("visibility-state","data",V.SIZE)])["capacity_bytes"]==32768
    for bad in ([*ROW[:3],ROW[4],ROW[4]], [*ROW[:2],65536,*ROW[3:]]):
        with pytest.raises(PatchError):V.payloads(0x14000,0x18000,bad,ROWS)
    sample=V.summarize(struct.pack("<12I",0,0,3,2,1,0x80004005,400,1000,0,900,0,1))
    assert sample["raw_timestamp_delta"]==100 and sample["last_success_pixels"]==400
    assert V.clean(sample)==sample
    assert V.clean({**sample,"gpu_busy_time_verified":True}) is None
    assert V.clean({**sample,"successful_returns":4}) is None
    from xbetune import reports as R
    report={"source_sha256":"a"*64,"patched_sha256":"b"*64}
    envelope={**sample,"schema":"xbetune-stage-sample-v1","source_sha256":"a"*64,"patched_sha256":"b"*64,"raw_pointer":12345}
    assert R.add_probe_sample(report,envelope) and report["stage_probe"]==sample
    assert not R.add_probe_sample(report,{**envelope,"source_sha256":"c"*64})

def test_guest_original_query_abi_status_and_boundary():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,state,sp,stop=0x14000,0x18000,0x28000,0x29000
    code,hooks=V.payloads(cave,state,ROW,ROWS);em.mem_write(cave,code)
    targets={ROW[1]:3,ROWS[0][1]:6,ROWS[1][1]:1}
    for t,n in targets.items():em.mem_write(t,b"\xc2"+struct.pack("<H",4*n))
    args=();status=0;ts=100;pixels=500
    def hook(m,addr,n,_):
        if addr not in targets:return
        top=m.reg_read(U.UC_X86_REG_ESP);argc=targets[addr]
        assert struct.unpack("<"+"I"*argc,bytes(m.mem_read(top+4,4*argc)))==args
        if addr==ROW[1] and status==0 and args==tuple(ROW[2:]):
            m.mem_write(ROW[3],struct.pack("<I",pixels));m.mem_write(ROW[4],struct.pack("<Q",ts))
        m.reg_write(U.UC_X86_REG_EAX,status);m.reg_write(U.UC_X86_REG_ECX,0x12345678);m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def invoke(i,values):
        nonlocal args
        args=values;call,h=hooks[i];stub=call+5+struct.unpack_from("<i",h,1)[0]
        em.mem_write(sp,struct.pack("<"+"I"*(len(args)+1),stop,*args));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(stub,stop,count=4000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4*(1+len(args))
        assert em.reg_read(U.UC_X86_REG_EAX)==status
        assert em.reg_read(U.UC_X86_REG_ECX)==0x12345678
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    def snap():return V.summarize(bytes(em.mem_read(state,V.SIZE)))
    invoke(1,(0,0,0,0,0,0));invoke(0,tuple(ROW[2:]))
    assert snap()["successful_returns"]==1 and snap()["raw_timestamp_delta"] is None
    ts=450;pixels=750;invoke(0,tuple(ROW[2:]))
    assert snap()["raw_timestamp_delta"]==350 and snap()["last_success_pixels"]==750
    status=0x80004005;invoke(0,tuple(ROW[2:]))
    assert snap()["other_returns"]==1 and snap()["last_success_pixels"]==750
    invoke(2,(0,));v=snap()
    assert v["fault_flags"]==8 and v["last_success_pixels"] is None and v["raw_timestamp_delta"] is None
    invoke(0,tuple(ROW[2:]));assert snap()["returned_calls"]==3
    # Fresh sample with mismatched original argument: the wrapper still invokes
    # the original call but never dereferences the mismatched pointer.
    em.mem_write(state,bytes(V.SIZE));status=0
    invoke(0,(7,0x1a000,ROW[4]))
    assert snap()["fault_flags"]==4 and snap()["returned_calls"]==0

def test_busy_or_invalid_capture():
    with pytest.raises(PatchError):V.summarize(struct.pack("<12I",1,*([0]*11)))
    raw=bytes(V.SIZE)
    reads=iter((raw,b"x"*V.SIZE))
    with pytest.raises(PatchError):V.capture(lambda *_:next(reads),0x18000)

import struct
import pytest
from xbetune import frame_timing_probe as T
from xbetune.patch import PatchError
from xbetune.xploder_adapter import shared_plan

P=[0x11020,0x12000,"D3DDevice_Swap"]
W=[0x11030,0x12100,"D3D_KickOffAndWaitForIdle"]
B=[[0x11040,0x12200,"Direct3D_CreateDevice"],[0x11050,0x12300,"D3DDevice_Reset"]]

def test_capture_and_report():
    code,hooks=T.payloads(0x14000,0x18000,P,W,B)
    assert len(hooks)==4
    assert shared_plan([("timing-code","code",len(code)),("timing-state","data",T.SIZE)])["capacity_bytes"]==32768
    sample=T.summarize(struct.pack("<16I",0,0,1,2,1,1,1000,0,100,0,0,0,1,0,1000,800))
    assert sample["last_presentation_interval_ticks"]==1000 and sample["last_original_wait_ticks"]==800
    assert T.clean(sample)==sample
    assert T.clean({**sample,"gpu_busy_time_verified":True}) is None
    assert T.clean({**sample,"last_original_wait_ticks":1001}) is None
    from xbetune import reports as R,failure_diagnosis as F
    r={"source_sha256":"a"*64,"patched_sha256":"b"*64,"baseline":"yes","outcome":"slow"}
    s={**sample,"schema":"xbetune-stage-sample-v1","source_sha256":"a"*64,"patched_sha256":"b"*64,"pointer":12345}
    assert R.add_probe_sample(r,s) and r["stage_probe"]==sample
    assert F.classify(r)["code"]=="original_sync_wait_dominant"
    assert not R.add_probe_sample(r,{**s,"source_sha256":"c"*64})
    with pytest.raises(PatchError):T.summarize(struct.pack("<16I",1,*([0]*15)))

def test_guest_timing_preserves_original_calls_and_discards_unmatched_intervals():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,state,sp,stop=0x14000,0x18000,0x28000,0x29000
    code,hooks=T.payloads(cave,state,P,W,B);em.mem_write(cave,code)
    targets={P[1]:1,W[1]:0,B[0][1]:6,B[1][1]:1}
    for target,argc in targets.items():em.mem_write(target,b"\xc2"+struct.pack("<H",argc*4) if argc else b"\xc3")
    args=();clock=iter(())
    def hook(m,addr,size,_):
        if cave<=addr<cave+len(code) and bytes(m.mem_read(addr,2))==b"\x0f\x31":
            t=next(clock)
            m.reg_write(U.UC_X86_REG_EAX,t&0xffffffff);m.reg_write(U.UC_X86_REG_EDX,t>>32)
            m.reg_write(U.UC_X86_REG_EIP,addr+2)
            return
        if addr not in targets:return
        top=m.reg_read(U.UC_X86_REG_ESP);argc=targets[addr]
        if argc:assert struct.unpack("<"+"I"*argc,bytes(m.mem_read(top+4,4*argc)))==args
        m.reg_write(U.UC_X86_REG_EAX,0xabcdef01);m.reg_write(U.UC_X86_REG_ECX,0x12345678);m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def invoke(i,values,stamps=()):
        nonlocal args,clock
        args=values;clock=iter(stamps);a,h=hooks[i];stub=a+5+struct.unpack_from("<i",h,1)[0]
        em.mem_write(sp,struct.pack("<"+"I"*(len(args)+1),stop,*args));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(stub,stop,count=4000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4*(len(args)+1)
        assert em.reg_read(U.UC_X86_REG_EAX)==0xabcdef01
        assert em.reg_read(U.UC_X86_REG_ECX)==0x12345678
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
        assert next(clock,None) is None
    def snap():return T.summarize(bytes(em.mem_read(state,T.SIZE)))
    base=0xfffffff0
    invoke(2,(0,0,0,0,0,0))
    invoke(0,(0,),(base,))
    invoke(1,(),(base+100,base+900))
    invoke(0,(0,),(base+1000,))
    v=snap()
    assert v["matched_intervals"]==1 and v["last_presentation_interval_ticks"]==1000 and v["last_original_wait_ticks"]==800
    invoke(0,(0,),(base+2000,))
    assert snap()["rejected_intervals"]==1
    invoke(1,(),(base+2100,base+2200));invoke(1,(),(base+2300,))
    invoke(0,(0,),(base+3000,))
    assert snap()["rejected_intervals"]==2
    invoke(3,(0,))
    v=snap();assert v["fault_flags"]==8 and v["last_original_wait_ticks"] is None and T.clean(v)==v
    invoke(0,(0,));assert snap()["presentation_entries"]==4

def test_inconsistent_timing_reports():
    sample=T.summarize(bytes(T.SIZE))
    assert T.clean(sample)==sample
    assert T.clean({**sample,"matched_intervals":1}) is None
    assert T.clean({**sample,"last_original_wait_ticks":1}) is None

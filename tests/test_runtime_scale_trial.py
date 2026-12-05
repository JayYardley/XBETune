import struct
import pytest
from xbetune import runtime_scale_trial as R,frame_timing_probe as T
from xbetune.patch import PatchError

P=[0x11007,0x12000,"D3DDevice_Swap"]
W=[0x11000,0x12100,"D3D_KickOffAndWaitForIdle"]
S=[0x11016,0x12400]
B=[[0x11040,0x12200,"Direct3D_CreateDevice"],[0x11050,0x12300,"D3DDevice_Reset"]]

def test_structure_and_budget():
    from xbetune.xploder_adapter import shared_plan
    code,hooks=R.payloads(0x14000,0x18000,P,W,B,S,.875,"6a00")
    assert len(hooks)==5
    assert shared_plan([("scale-trial-code","code",len(code)),("scale-trial-state","data",R.SIZE)])["capacity_bytes"]==32768
    assert not R.summarize(bytes(R.SIZE))["trial_sequence_complete"]
    with pytest.raises(PatchError):R.payloads(0x14000,0x18000,P,W,B,S,.5,"6a00")
    with pytest.raises(PatchError):R.payloads(0x14000,0x18000,P,W,B,S,.875,"6a01")
    with pytest.raises(PatchError):R.payloads(0x14000,0x18000,P,W,B,[S[0]+1,S[1]],.875,"6a00")

def test_guest_actuator_aba_and_native_fallback():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,target,state,sp,stop=0x14000,0x12400,0x18000,0x28000,0x29000
    code=R.actuator(cave,target,state,.875);em.mem_write(cave,code);em.mem_write(target,b"\xc2\x08\x00")
    args=[]
    def hook(m,addr,n,_):
        if addr!=target:return
        top=m.reg_read(U.UC_X86_REG_ESP)
        args.append(struct.unpack("<2f",bytes(m.mem_read(top+4,8))))
        m.reg_write(U.UC_X86_REG_EAX,0x12345678);m.reg_write(U.UC_X86_REG_ECX,0xabcdef01);m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def put(off,n):em.mem_write(state+off,struct.pack("<I",n))
    def invoke(n,raw=struct.pack("<2f",1.,1.)):
        put(T.BOUND,1);put(T.ENTRIES,n);put(T.VALID,1);put(T.MATCHED,n-1);put(T.WAITS,n)
        put(T.FRAME,1000 if n<=R.WINDOW+1 else 800);put(T.WAIT,400)
        em.mem_write(sp,struct.pack("<I",stop)+raw);em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(cave,stop,count=4000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+12
        assert bytes(em.mem_read(sp+4,8))==raw
        assert em.reg_read(U.UC_X86_REG_EAX)==0x12345678 and em.reg_read(U.UC_X86_REG_ECX)==0xabcdef01
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    def snap():return R.summarize(bytes(em.mem_read(state,R.SIZE)))
    for n in range(1,R.WINDOW*3+2):
        invoke(n)
        assert args[-1]==((.875,.875) if R.WINDOW+1<=n<=2*R.WINDOW else (1.,1.))
    v=snap()
    assert v["trial_sequence_complete"] and v["reduced_factor_requests"]==R.WINDOW
    assert [p["samples"] for p in v["phases"]]==[R.SAMPLES]*3
    assert not v["effective_raster_verified"]
    put(T.FAULT,8);put(T.BOUND,2)
    # Call the original scale again: fault prevents any further reduced request.
    em.mem_write(sp,struct.pack("<I2f",stop,1.,1.));em.reg_write(U.UC_X86_REG_ESP,sp)
    em.emu_start(cave,stop,count=4000)
    assert args[-1]==(1.,1.) and not snap()["trial_sequence_complete"]
    em.mem_write(state,bytes(R.SIZE));invoke(1);invoke(2,struct.pack("<2f",.75,1.))
    assert args[-1]==(.75,1.) and snap()["trial_fault"]

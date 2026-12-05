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


@pytest.mark.parametrize("improved",[True,False])
def test_response_hold_is_bounded_and_empirical(improved):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,target,state,sp,stop=0x14000,0x12400,0x18000,0x28000,0x29000
    code=R.actuator(cave,target,state,.875,response=True);em.mem_write(cave,code);em.mem_write(target,b"\xc2\x08\x00")
    requested=[]
    def hook(m,addr,n,_):
        if addr==target:
            top=m.reg_read(U.UC_X86_REG_ESP);requested.append(struct.unpack("<2f",bytes(m.mem_read(top+4,8))))
            m.reg_write(U.UC_X86_REG_EAX,0x12345678)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def put(off,n):em.mem_write(state+off,struct.pack("<I",n))
    def invoke(n):
        put(T.BOUND,1);put(T.ENTRIES,n);put(T.VALID,1);put(T.MATCHED,n-1);put(T.WAITS,n)
        reduced=R.WINDOW+2<=n<=2*R.WINDOW+1
        put(T.FRAME,800 if reduced and improved else 1000)
        put(T.WAIT,600 if reduced and improved else 800)
        em.mem_write(sp,struct.pack("<I2f",stop,1.,1.));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(cave,stop,count=5000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+12 and em.reg_read(U.UC_X86_REG_EAX)==0x12345678
    def snap():return R.summarize(bytes(em.mem_read(state,R.RESPONSE_SIZE)),response=True)
    for n in range(1,3*R.WINDOW+2):invoke(n)
    v=snap()
    assert v["trial_sequence_complete"] and R.response_decision(v["phases"])==improved
    assert v["response_decision"]==("bounded_reduced_hold" if improved else "no_benefit")
    assert requested[-1]==((.875,.875) if improved else (1.,1.))
    assert R.assessment(v)["status"]==("consistent_measured_benefit" if improved else "benefit_not_established")
    for n in range(3*R.WINDOW+2,3*R.WINDOW+R.HOLD_LIMIT+2):invoke(n)
    v=snap()
    assert v["hold_requests"]==(R.HOLD_LIMIT if improved else 0)
    assert v["original_request_after_hold"]==improved
    assert requested[-1]==(1.,1.)
    assert sum(p==(.875,.875) for p in requested)==R.WINDOW+(R.HOLD_LIMIT if improved else 0)

def test_response_analysis_rejects_unstable_baselines_and_wait_only_changes():
    def phase(f,w):return {"samples":32,"presentation_ticks":32*f,"original_wait_ticks":32*w}
    assert R.response_decision([phase(1000,800),phase(800,600),phase(1010,805)])
    assert not R.response_decision([phase(1000,800),phase(800,600),phase(1500,1000)])
    assert not R.response_decision([phase(1000,800),phase(1000,600),phase(1000,800)])
    assert not R.response_decision([phase(1000,800),phase(800,800),phase(1000,800)])
    assert R.assessment({"mode":R.MODE,"trial_sequence_complete":False})=={"status":"incomplete_or_invalid"}
    with pytest.raises(PatchError):R.descriptor_response({"trial_response":False})
    assert R.summarize(bytes(R.RESPONSE_SIZE),response=True)["response_decision"]=="pending"
    assert R.state_size(False)==144 and R.state_size(True)==156


def test_repeated_runtime_response_requalifies_and_withdraws():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,target,state,sp,stop=0x14000,0x12400,0x18000,0x28000,0x29000
    code=R.actuator(cave,target,state,.875,response=True,repeat=True)
    em.mem_write(cave,code);em.mem_write(target,b"\xc2\x08\x00")
    requested=[]
    def hook(m,addr,n,_):
        if addr==target:
            top=m.reg_read(U.UC_X86_REG_ESP);requested.append(struct.unpack("<2f",bytes(m.mem_read(top+4,8))))
            m.reg_write(U.UC_X86_REG_EAX,0x12345678)
    em.hook_add(u.UC_HOOK_CODE,hook)
    def put(off,n):em.mem_write(state+off,struct.pack("<I",n))
    def get(off):return struct.unpack("<I",bytes(em.mem_read(state+off,4)))[0]
    def snap():return R.summarize(bytes(em.mem_read(state,R.REPEAT_SIZE)),response=True,repeat=True)
    for n in range(1,1500):
        cycle=get(R.CYCLES);phase=get(R.PHASE)
        reduced=bool(requested and requested[-1]==(.875,.875))
        # Cycle 1: measurable benefit, but deterioration in the hold.
        # Cycle 2: no benefit. Cycle 3: stable measured benefit.
        useful=reduced and ((cycle==0 and phase==1) or cycle==2 and phase==1 or cycle==3 and phase==3)
        put(T.BOUND,1);put(T.ENTRIES,n);put(T.VALID,1);put(T.MATCHED,n-1);put(T.WAITS,n)
        put(T.FRAME,(800 if useful else 1000) if n>1 else 0);put(T.WAIT,(600 if useful else 800) if n>1 else 0)
        em.mem_write(sp,struct.pack("<I2f",stop,1.,1.));em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(cave,stop,count=8000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+12 and em.reg_read(U.UC_X86_REG_EAX)==0x12345678
        v=snap()
        assert not v["trial_fault"]
        if v["all_comparison_cycles_finished"]:break
    assert v["all_comparison_cycles_finished"] and v["completed_comparison_cycles"]==3
    assert v["early_native_returns"]==1 and v["last_hold_end_reason"]=="limit"
    assert v["total_additional_reduced_requests"]==R.HOLD_LIMIT+R.WARMUP+R.BAD_LIMIT
    assert requested[-1]==(1.,1.) and not v["effective_raster_verified"]
    assert sum(a==(.875,.875) for a in requested)==3*R.WINDOW+v["total_additional_reduced_requests"]
    assert R.state_size(True,True)==180
    with pytest.raises(PatchError):R.state_size(False,True)
    with pytest.raises(PatchError):R.descriptor_repeat({"trial_repeat":True})
    assert R.descriptor_repeat({"trial_response":True,"trial_repeat":True})
    assert R.summarize(bytes(R.REPEAT_SIZE),response=True,repeat=True)["completed_comparison_cycles"]==0

def test_repeated_payload_in_shared_workspace():
    from xbetune.xploder_adapter import shared_plan
    code,hooks=R.payloads(0x14000,0x18000,P,W,B,S,.875,"6a00",response=True,repeat=True)
    assert len(hooks)==5
    assert shared_plan([("scale-trial-code","code",len(code)),("scale-trial-state","data",R.REPEAT_SIZE)])["capacity_bytes"]==32768

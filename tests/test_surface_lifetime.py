import struct
import pytest
from xbetune import surface_lifetime as S
from xbetune.patch import PatchError

def raw(rows,*,fault=0,active=0):
    return struct.pack("<4I",active,fault,len(rows),0)+b"".join(struct.pack("<6I",*r) for r in rows)+bytes((S.CAPACITY-len(rows))*S.ROW)

def test_nominal_footprint_and_pointer_reuse():
    a=(1,0xdeadbeef,640,480,6,0)
    b=(1,0xfeedface,1280,720,5,0)
    rows=[a,b,(2,a[1],0,0,0,1),(2,a[1],0,0,0,0),a]
    v=S.summarize(raw(rows))
    assert v["successful_creations"]==3 and v["matched_zero_release_returns"]==1
    assert v["observed_live_resources"]==2
    assert v["nominal_peak_pixel_bytes"]==640*480*4+1280*720*2
    assert v["nominal_live_pixel_bytes"]==v["nominal_peak_pixel_bytes"]
    assert S.clean(v)==v and not v["actual_gpu_bytes_verified"]
    for bad in ({"nominal_peak_pixel_bytes":1},{"actual_gpu_bytes_verified":True},{"observed_live_resources":1}):
        assert S.clean({**v,**bad}) is None

def test_invalid_coverage_and_unknown_format_withhold_totals():
    a=(1,1234,640,480,6,0)
    for r in (raw([a,a]),raw([a,(2,5678,0,0,0,0)]),raw([a],fault=1)):
        v=S.summarize(r)
        assert v["coverage_incomplete"] and v["nominal_peak_pixel_bytes"] is None
        assert S.clean(v)==v
    v=S.summarize(raw([(1,1234,640,480,0xffffffff,0)]))
    assert v["unknown_format_or_dimensions"] and v["observed_live_resources"]==1
    assert v["nominal_live_pixel_bytes"] is None
    assert S.clean(v)==v
    with pytest.raises(PatchError):S.summarize(raw([],active=1))
    v=S.summarize(raw([(1,0,640,480,6,0x80004005)]))
    assert v["failed_creations"]==1 and not v["coverage_incomplete"]

def test_guest_pair_records_success_failure_release_and_preserves_abi():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,release,target,free,state,slot,sp,stop=0x11000,0x11400,0x12000,0x12100,0x13000,0x14000,0x18000,0x19000
    em.mem_write(cave,S.blob(cave,target,state,1,slot))
    em.mem_write(release,S.blob(release,free,state,2,slot))
    em.mem_write(target,b"\xc2\x10\x00");em.mem_write(free,b"\xc2\x04\x00")
    args=(640,480,6,slot);result=0;pointer=0xdeadbeef
    def hook(m,address,size,user):
        if address in (target,free):
            n=4 if address==target else 1
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,n*4)))==args
            if address==target and not result&0x80000000:
                m.mem_write(slot,struct.pack("<I",pointer))
            m.reg_write(U.UC_X86_REG_EAX,result)
            m.reg_write(U.UC_X86_REG_ECX,0x1234)
            m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for code,args,result,pointer in [
        (cave,(640,480,6,slot),0,0xdeadbeef),
        (cave,(1280,720,6,slot),0,0xfeedface),
        (cave,(640,480,6,slot),0x80004005,0),
        (release,(0xdeadbeef,),1,0),
        (release,(0xdeadbeef,),0,0),
    ]:
        em.mem_write(sp,struct.pack("<"+"I"*(len(args)+1),stop,*args))
        em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(code,stop,count=3000)
        assert em.reg_read(U.UC_X86_REG_EAX)==result
        assert em.reg_read(U.UC_X86_REG_ECX)==0x1234
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4*(len(args)+1)
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    v=S.summarize(bytes(em.mem_read(state,S.SIZE)))
    assert v["events"]==5 and v["successful_creations"]==2 and v["failed_creations"]==1
    assert v["matched_zero_release_returns"]==1 and v["observed_live_resources"]==1
    assert v["nominal_live_pixel_bytes"]==1280*720*4
    assert v["nominal_peak_pixel_bytes"]==(640*480+1280*720)*4
    assert not v["coverage_incomplete"]
    # A successful result with unchanged slot cannot establish identity.
    args=(640,480,6,slot);result=0;pointer=0xfeedface
    em.mem_write(sp,struct.pack("<5I",stop,*args));em.reg_write(U.UC_X86_REG_ESP,sp)
    em.emu_start(cave,stop,count=3000)
    assert S.summarize(bytes(em.mem_read(state,S.SIZE)))["coverage_incomplete"]

def test_continuous_guest_pair():
    from xbetune import surface_ledger as L
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000)
    cave,release,target,free,state,slot,sp,stop=0x11000,0x11400,0x12000,0x12100,0x13000,0x14000,0x18000,0x19000
    em.mem_write(cave,L.blob(cave,target,state,1,slot))
    em.mem_write(release,L.blob(release,free,state,2,slot))
    em.mem_write(target,b"\xc2\x10\x00");em.mem_write(free,b"\xc2\x04\x00")
    args=(640,480,6,slot);result=0;pointer=0xdeadbeef
    def hook(m,address,size,user):
        if address in (target,free):
            n=4 if address==target else 1
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack("<"+"I"*n,bytes(m.mem_read(top+4,n*4)))==args
            if address==target and not result&0x80000000:
                m.mem_write(slot,struct.pack("<I",pointer))
            m.reg_write(U.UC_X86_REG_EAX,result)
            m.reg_write(U.UC_X86_REG_ECX,0x1234)
            m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for code,args,result,pointer in [
        (cave,(640,480,6,slot),0,0xdeadbeef),
        (cave,(1280,720,6,slot),0,0xfeedface),
        (cave,(640,480,6,slot),0x80004005,0),
        (release,(0xdeadbeef,),1,0),
        (release,(0xdeadbeef,),0,0),
    ]:
        em.mem_write(sp,struct.pack("<"+"I"*(len(args)+1),stop,*args))
        em.reg_write(U.UC_X86_REG_ESP,sp)
        em.emu_start(code,stop,count=3000)
        assert em.reg_read(U.UC_X86_REG_EAX)==result
        assert em.reg_read(U.UC_X86_REG_ECX)==0x1234
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+4*(len(args)+1)
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    v=L.summarize(bytes(em.mem_read(state,L.SIZE)))
    assert v["events"]==5 and v["successful_creations"]==2 and v["failed_creations"]==1
    assert v["matched_zero_release_returns"]==1 and v["observed_live_resources"]==1
    assert v["nominal_live_pixel_bytes"]==1280*720*4
    assert v["nominal_peak_pixel_bytes"]==(640*480+1280*720)*4
    assert not v["coverage_incomplete"]
    # Reuse the same live slots far beyond the finite trace capacity.
    for i in range(80):
        for code,args,result,pointer in [(release,(0xfeedface,),0,0),(cave,(640,480,6,slot),0,0xdeadbeef),(release,(0xdeadbeef,),0,0),(cave,(1280,720,6,slot),0,0xfeedface)]:
            em.mem_write(sp,struct.pack("<"+"I"*(len(args)+1),stop,*args))
            em.reg_write(U.UC_X86_REG_ESP,sp)
            em.emu_start(code,stop,count=3000)
            assert em.reg_read(U.UC_X86_REG_ESP)==sp+4*(len(args)+1)
    v=L.summarize(bytes(em.mem_read(state,L.SIZE)))
    assert v["events"]==325 and v["observed_live_resources"]==1
    assert v["nominal_peak_pixel_bytes"]==(640*480+1280*720)*4
    assert v["nominal_live_pixel_bytes"]==1280*720*4
    assert L.clean(v)==v
    # A successful result with unchanged slot cannot establish identity.
    args=(640,480,6,slot);result=0;pointer=0xfeedface
    em.mem_write(sp,struct.pack("<5I",stop,*args));em.reg_write(U.UC_X86_REG_ESP,sp)
    em.emu_start(cave,stop,count=3000)
    assert L.summarize(bytes(em.mem_read(state,L.SIZE)))["coverage_incomplete"]

import struct
import pytest
from xbetune import fmv_continuous as C,fmv_resource_trace as F
from xbetune.patch import PatchError
from tests.test_fmv_resource_trace import CREATE,VIEW,LOCK,COPY

def sample(rows):
    ring=[bytes(F.ROW) for _ in range(F.CAPACITY)];life=[]
    for i,r in enumerate(rows,1):
        row=struct.pack("<8I",*r[:7],i)
        ring[(i-1)%F.CAPACITY]=row
        if r[0] in (1,2,5):life.append(row)
    return struct.pack("<4I",0,0,len(rows),len(life))+b"".join(ring)+b"".join(life[:F.CAPACITY])+bytes(max(0,F.CAPACITY-len(life))*F.ROW)

def release(ptr,count=0):return (5,ptr,count,0,0,0,0,0)

def test_rolling_churn_preserves_selected_cleanup_and_new_generation():
    rows=[CREATE,VIEW]+[LOCK,COPY]*100+[release(VIEW[3]),release(CREATE[1]),CREATE,VIEW,LOCK,COPY]
    v=C.summarize(sample(rows))
    assert v["total_selected_events"]==len(rows)
    assert v["rolling_events_overwritten"]==len(rows)-32
    assert v["counts"]["observed_texture_generations"]==2
    assert v["counts"]["matched_texture_zero_returns"]==1
    assert v["counts"]["matched_surface_zero_returns"]==1
    assert v["recent_copy_entries"]>0
    assert C.clean(v)==v and not v["complete_lifetime_verified"]
    assert "1048576" not in str(v)

def test_nonzero_release_not_final_and_prefix_loss_visible():
    v=C.summarize(sample([CREATE,VIEW,release(CREATE[1],1),CREATE]))
    assert v["counts"]["matched_texture_zero_returns"]==0
    assert v["counts"]["ambiguous_lifecycle_events"]==1
    v=C.summarize(sample([CREATE,VIEW]+[release(CREATE[1],1)]*40))
    assert v["lifecycle_events_omitted"]==10
    assert not v["patch_eligible"]

def test_corrupted_ring_sequence_rejected():
    raw=bytearray(sample([CREATE,VIEW,LOCK,COPY]))
    struct.pack_into("<I",raw,F.HEADER+28,99)
    with pytest.raises(PatchError):C.summarize(raw)
    v=C.summarize(sample([CREATE]))
    v["complete_lifetime_verified"]=True
    assert C.clean(v) is None

def test_native_rolling_wrap_and_release_abi():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,target,state,slot,sp,stop=0x11000,0x12000,0x13000,0x16000,0x28000,0x29000
    em.mem_write(cave,F.blob(cave,target,state,5,slot,rolling=True))
    em.mem_write(target,b"\xc2\x04\x00")
    def hook(m,addr,size,user):
        if addr==target:
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack("<I",bytes(m.mem_read(top+4,4)))==(0xdeadbeef,)
            m.reg_write(U.UC_X86_REG_EAX,0)
            m.reg_write(U.UC_X86_REG_EFLAGS,0x647)
    em.hook_add(u.UC_HOOK_CODE,hook)
    for i in range(40):
        em.mem_write(sp,struct.pack("<2I",stop,0xdeadbeef))
        em.reg_write(U.UC_X86_REG_ESP,sp);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
        em.emu_start(cave,stop,count=3000)
        assert em.reg_read(U.UC_X86_REG_ESP)==sp+8
        assert em.reg_read(U.UC_X86_REG_EAX)==0
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0xcd5==0x647&0xcd5
    v=C.summarize(bytes(em.mem_read(state,C.SIZE)))
    assert v["total_selected_events"]==40
    assert v["lifecycle_events_omitted"]==8
    assert v["counts"]["unmatched_zero_returns"]==32

def test_optional_runtime_useful():
    from xbetune.native_xemu import useful
    assert useful(C.summarize(sample([CREATE])),C.MODE)
    assert not useful(C.summarize(sample([])),C.MODE)

import struct
import pytest
from xbetune import native_scanout as S,native_backend_policy as P

def test_policy_does_not_infer_ownership():
    raw=bytearray(S.STATE_BYTES);struct.pack_into("<9I",raw,40,100,50,1,3,4,0x1000,0x2000,1,0)
    obs=S.decode(raw);assert obs["scanout_observed"] and obs["pvideo_conflict_observed"]
    d=P.select(native_observation=obs,clear_recognized=True)
    assert d["independent_pvideo"]=="blocked_game_video_overlay_activity" and not d["automatic_framebuffer_write_authorized"]
    assert d["automatic_visible_backend"] is None

def test_observer_requires_completed_av_and_records_rotations():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as R
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);base=0x10000;state=0x20000;target=0x30000;stack=0x40000
    for addr in (base,state,target,stack,0xfd600000,0xfd008000):vm.mem_map(addr,0x1000)
    vm.mem_write(base,S.present_blob(base,state,target))
    def run():
        vm.reg_write(R.UC_X86_REG_ESP,stack+0x800);vm.emu_start(base,target,count=200)
    run();assert S.decode(bytes(vm.mem_read(state,S.STATE_BYTES)))["stable_scanout_samples"]==0
    # AV completed step zero with standard register base and nonzero pitch.
    vm.mem_write(state+8,struct.pack("<8I",1,0,S.BASE,0,1,0x12,2560,0x1000))
    vm.mem_write(S.REGS[0],struct.pack("<I",0x1000));run()
    vm.mem_write(S.REGS[0],struct.pack("<I",0x2000));vm.mem_write(S.REGS[1],struct.pack("<I",1));run()
    obs=S.decode(bytes(vm.mem_read(state,S.STATE_BYTES)))
    assert obs["stable_scanout_samples"]==2 and obs["scanout_address_changes"]==1 and obs["pvideo_active_samples"]==1
    assert not obs["surface_binding_verified"]

def test_yuy2_conversion_and_padding():
    from tests.test_native_overlay import emulator,RAM
    vm,call=emulator("xbt_native_yuy2")
    src=RAM;dst=RAM+0x1000
    vm.mem_write(src,b"\x00\x00\xff\xff"+b"\x99"*4)
    vm.mem_write(dst,b"\xa5"*8)
    assert call(src,8,8,dst,8,8,2,1)==1
    assert bytes(vm.mem_read(dst,8))==b"\x10\x80\xeb\x80"+b"\xa5"*4
    assert call(src,8,8,dst,8,8,3,1)==0
    assert call(src,8,8,src,8,8,2,1)==0

def test_pvideo_failure_not_overridden_by_idle_samples():
    for obs in ({},{"stable_scanout_samples":50,"scanout_observed":True,"pvideo_conflict_observed":False}):
        d=P.select(native_observation=obs,clear_recognized=True)
        assert d["independent_pvideo"]=="blocked_physical_fixture_failed"
        assert d["research_only_backends"]==["independent_pvideo"]
        assert d["preferred_order"]==["native_cpu","legacy_clear"]
        assert d["automatic_visible_backend"] is None

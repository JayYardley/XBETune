import struct
from xbetune import native_bootstrap as B
def test_tail_entry_preserves_callee_arguments_and_return():
    import pytest
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);vm.mem_map(0x10000,0x10000)
    cave,slot,state,target,stop,sp=0x11000,0x12000,0x13000,0x14000,0x15000,0x1e000
    vm.mem_write(cave,B.av_entry_payload(cave,state,slot));vm.mem_write(slot,struct.pack("<I",target))
    vm.mem_write(target,b"\x8b\x44\x24\x18\xc2\x18\x00")
    vm.mem_write(sp,struct.pack("<7I",stop,0xfd000000,0,0x88030002,0x12,5120,0x100000))
    vm.reg_write(UC_X86_REG_ESP,sp);vm.emu_start(cave,stop,count=1000)
    assert vm.reg_read(UC_X86_REG_ESP)==sp+28
    assert vm.reg_read(UC_X86_REG_EAX)==0x100000
    row=B.decode_av_entry(bytes(vm.mem_read(state,B.AV_STATE_BYTES)))
    assert row["last_entered_request"]["mode"]==0x88030002
    assert row["last_completed_request"] is None and not row["surface_binding_verified"]

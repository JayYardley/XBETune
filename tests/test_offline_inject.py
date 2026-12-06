import struct
from types import SimpleNamespace as NS
import pytest
from xbetune import offline_inject as O
from xbetune.patch import PatchError

def test_requires_review_and_bounded_abi():
    with pytest.raises(PatchError,match="review"):O.build(None,None,[1],variant=1)
    with pytest.raises(PatchError):O.hook(0x10000,0x11000,0x12000,0x13000,0x14000,[1]*5,0,7)
    with pytest.raises(PatchError):O.import_slots(NS(kernel_imports={}))

def test_hook_copies_stack_and_preserves_return():
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    vm.mem_map(0x10000,0x20000)
    cave,target,logger,config,row,stop,sp=0x11000,0x12000,0x13000,0x14000,0x14100,0x15000,0x2e000
    slots=[0x16000+i*4 for i in range(5)]
    vm.mem_write(cave,O.hook(cave,target,logger,config,row,slots,0,2))
    # Return arg1 + arg2, standard stdcall. C logger mock clobbers EAX.
    vm.mem_write(target,b"\x8b\x44\x24\x04\x03\x44\x24\x08\xc2\x08\x00")
    vm.mem_write(logger,b"\xb8\x99\x00\x00\x00\xc3")
    for a,b in [(7,9),(3,4)]:
        vm.mem_write(sp,struct.pack("<3I",stop,a,b))
        vm.reg_write(UC_X86_REG_ESP,sp)
        vm.emu_start(cave,stop,count=2000)
        assert vm.reg_read(UC_X86_REG_ESP)==sp+12
        assert vm.reg_read(UC_X86_REG_EAX)==a+b
    assert struct.unpack("<5I",vm.mem_read(row,20))==(1,1,16,7,9)

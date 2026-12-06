import struct
from types import SimpleNamespace as NS
from xbetune import native_allocations as A

def test_virtual_region_detail_is_not_physical_usage():
    x=NS(read_va=lambda va,n:b"\xff\x15"+struct.pack("<I",0x1234),kernel_imports={0x1234:184})
    raw=struct.pack("<10I",3,0x1000,3,0,0,2,0x1000,65536,65536,0)
    row=A.decode(x,[0x2000],raw,raw)["allocation_sites"][0]
    assert row["completed_region_bytes_observed"] and row["largest_commit_region_bytes"]==65536
    assert not row["request_bytes_observed"]
    assert "reclaimed_bytes" not in row

def test_proven_ebp_region_argument():
    ops=[("push","ebp"),("mov","ebp, esp"),("sub","esp, 0x20"),
         ("push","4"),("push","0x1000"),("lea","eax, [ebp - 4]"),("push","eax"),
         ("push","0"),("lea","eax, [ebp - 8]"),("push","eax"),("call","dword ptr [0x1234]")]
    ins=[(0x10000+i*4,4,m,o) for i,(m,o) in enumerate(ops)]
    res=NS(disasm_function=lambda va:ins,branch_destinations=set())
    assert A.frame_slot(res,ins[-1][0])==-4
    res.branch_destinations.add(ins[5][0])
    assert A.frame_slot(res,ins[-1][0]) is None

def test_virtual_success_details_preserve_return_and_stack():
    import pytest
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EBP
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);vm.mem_map(0x10000,0x10000)
    cave,slot,state,detail,target,stop,sp=0x11000,0x12000,0x13000,0x13100,0x14000,0x15000,0x1e000
    fp=sp+0x100
    vm.mem_write(cave,A.virtual_blob(cave,slot,state,detail=detail,frame_offset=-4))
    vm.mem_write(slot,struct.pack("<I",target))
    vm.mem_write(target,b"\x31\xc0\xc2\x14\x00")
    vm.mem_write(fp-4,struct.pack("<I",0x20000))
    vm.mem_write(sp,struct.pack("<6I",stop,0,0,fp-4,0x1000,4))
    vm.reg_write(UC_X86_REG_ESP,sp);vm.reg_write(UC_X86_REG_EBP,fp)
    vm.emu_start(cave,stop,count=1000)
    assert vm.reg_read(UC_X86_REG_ESP)==sp+24 and vm.reg_read(UC_X86_REG_EAX)==0
    assert struct.unpack("<6I",vm.mem_read(detail,24))==(0,1,0x1000,0x20000,0x20000,0)

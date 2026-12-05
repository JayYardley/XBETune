import struct
import pytest
from xbetune import native_bootstrap as B,xploder_adapter as X
from xbetune.xbe import Xbe,ENTRY_KEYS
from tests.test_xploder_adapter import fixture,fake

@pytest.mark.parametrize("kind",["retail","debug"])
def test_loader_redirect_no_original_code_edits(tmp_path,kind):
    raw=bytearray(fixture());original=Xbe(raw)
    struct.pack_into("<I",raw,0x128,original.entry_point^ENTRY_KEYS[kind])
    from xbetune.xbe import THUNK_KEYS
    struct.pack_into("<I",raw,0x158,original.thunk_addr^THUNK_KEYS[kind])
    p=tmp_path/"source.xbe";p.write_bytes(raw);helper=tmp_path/"helper.exe";helper.write_bytes(b"fixture")
    result,_,_=X.shared_workspace(p,[("code","code",4096),("data","data",4112)],helper,runner=fake)
    parent=Xbe(result);cave,state=[s.vaddr for s in parent.sections[-2:]]
    session,code=B.entry_session(parent,cave,state)
    patched=Xbe(session.xbe.data)
    assert patched.entry_point==cave and patched.build_type==kind
    assert patched.kernel_imports==parent.kernel_imports
    assert all(parent.section_bytes(s)==patched.section_bytes(t) for s,t in zip(parent.sections[:-2],patched.sections[:-2]))
    assert patched.read_va(cave,len(code))==code
    session.rollback_all()
    assert bytes(session.xbe.data)==result

def test_entry_stub_preserves_registers_flags_stack():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as R
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);base=0x10000;state=0x20000;target=0x30000;stack=0x40000
    for addr in (base,state,target,stack):vm.mem_map(addr,0x1000)
    vm.mem_write(base,B.entry_payload(base,state,target))
    regs=[R.UC_X86_REG_EAX,R.UC_X86_REG_EBX,R.UC_X86_REG_ECX,R.UC_X86_REG_EDX,R.UC_X86_REG_ESI,R.UC_X86_REG_EDI,R.UC_X86_REG_EBP]
    for i,r in enumerate(regs):vm.reg_write(r,0x12340000+i)
    vm.reg_write(R.UC_X86_REG_ESP,stack+0x800);vm.reg_write(R.UC_X86_REG_EFLAGS,0x246)
    vm.emu_start(base,target,count=40)
    assert [vm.reg_read(r) for r in regs]==[0x12340000+i for i in range(len(regs))]
    assert vm.reg_read(R.UC_X86_REG_ESP)==stack+0x800
    assert vm.reg_read(R.UC_X86_REG_EFLAGS)==0x246
    assert struct.unpack("<I",vm.mem_read(state,4))[0]==1

def test_av_wrapper_preserves_arguments_and_return():
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as R
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);base=0x10000;state=0x20000;target=0x30000;stack=0x40000;slot=0x50000;stop=0x60000
    for addr in (base,state,target,stack,slot,stop):vm.mem_map(addr,0x1000)
    vm.mem_write(base,B.av_payload(base,state,slot));vm.mem_write(slot,struct.pack("<I",target))
    vm.mem_write(target,b"\xb8\x34\x12\x00\x00\xc2\x18\x00")
    sp=stack+0x800;args=(0xfd000000,1,0x123,0x12,2560,0x100000)
    vm.mem_write(sp,struct.pack("<7I",stop,*args));vm.reg_write(R.UC_X86_REG_ESP,sp)
    seen=[]
    def check(uc,address,size,data):
        if address==target:
            p=uc.reg_read(R.UC_X86_REG_ESP)
            seen.extend(struct.unpack("<6I",uc.mem_read(p+4,24)))
    vm.hook_add(u.UC_HOOK_CODE,check)
    vm.emu_start(base,stop,count=200)
    assert tuple(seen)==args
    assert vm.reg_read(R.UC_X86_REG_EAX)==0x1234 and vm.reg_read(R.UC_X86_REG_ESP)==sp+28
    obs=B.decode_av(bytes(vm.mem_read(state,B.AV_STATE_BYTES)))
    assert obs["last_completed_request"]["pitch"]==2560
    assert obs["last_completed_request"]["framebuffer_value"]==0x100000
    assert not obs["surface_binding_verified"]

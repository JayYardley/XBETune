import struct
import pytest
from xbetune import fmv_resource_trace as T
from xbetune.patch import PatchError

CREATE=(1,0x100000,640,480,0x1e,0,0,0)
VIEW=(2,0x100000,0,0x200000,0,0,0,0)
LOCK=(3,0x200000,0x300000,0,0,0,0,0)
COPY=(4,0x400000,2560,480,3,0,0,0)

def raw(rows,fault=0,full=0):
    return struct.pack("<4I",0,fault,len(rows),full)+b"".join(struct.pack("<8I",*r) for r in rows)+bytes((T.CAPACITY-len(rows))*T.ROW)

def test_selected_ordered_chain_and_no_pointer_export():
    r=T.summarize(raw([CREATE,VIEW,LOCK,COPY,LOCK,COPY]))
    assert r["status"]=="selected_ordered_chain_observed"
    assert r["counts"]["compatible_copy_entries"]==2
    assert T.clean(r)==r
    assert "0x100000" not in str(r) and "1048576" not in str(r)
    assert not r["runtime_resource_identity_verified"] and not r["lock_success_verified"]
    r["patch_eligible"]=True
    assert T.clean(r) is None

def test_mismatches_generation_and_overlap():
    assert T.summarize(raw([CREATE,VIEW,LOCK,COPY],fault=1))["status"]=="coverage_fault"
    wrong=(3,0x300000,0x300000,0,0,0,0,0)
    for rows in ([CREATE,VIEW,wrong,COPY],[CREATE,VIEW,COPY],[CREATE,CREATE,VIEW,LOCK,COPY]):
        assert T.summarize(raw(rows))["status"]=="ambiguous_sequence"
    bad=(4,0x400000,1280,480,3,0,0,0)
    assert T.summarize(raw([CREATE,VIEW,LOCK,bad]))["status"]=="insufficient_or_incompatible_observations"
    assert T.summarize(raw([CREATE,VIEW,LOCK]))["counts"]["ordered_copy_entries"]==0
    with pytest.raises(PatchError):T.summarize(raw([CREATE],full=1))

@pytest.mark.parametrize("kind,argc,args,ret",[
    (1,7,(640,480,1,0,0x1e,0,0x16000),0),
    (2,2,(0x100000,0),0x200000),
    (3,4,(0x200000,0x300000,0,0),0xdeadbeef),
    (4,7,(0x500000,0x400000,2560,480,0,0,3),None)])
def test_wrapper_original_arguments_stack_and_record(kind,argc,args,ret):
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as U
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x20000)
    cave,target,state,slot,sp,stop=0x11000,0x12000,0x13000,0x16000,0x28000,0x29000
    em.mem_write(cave,T.blob(cave,target,state,kind,slot))
    if kind!=4:em.mem_write(target,b"\xc2"+struct.pack("<H",argc*4))
    def hook(m,addr,size,user):
        if addr==target:
            top=m.reg_read(U.UC_X86_REG_ESP)
            assert struct.unpack(f"<{argc}I",bytes(m.mem_read(top+4,argc*4)))==args
            if kind==1:m.mem_write(slot,struct.pack("<I",0x100000))
            if kind!=4:
                m.reg_write(U.UC_X86_REG_EAX,ret)
                m.reg_write(U.UC_X86_REG_ECX,0x1234)
                m.reg_write(U.UC_X86_REG_EFLAGS,0x247)
    em.hook_add(u.UC_HOOK_CODE,hook)
    em.mem_write(sp,struct.pack(f"<{argc+1}I",stop,*args))
    em.reg_write(U.UC_X86_REG_ESP,sp);em.reg_write(U.UC_X86_REG_EFLAGS,0x203)
    em.emu_start(cave,target if kind==4 else stop,count=3000)
    assert em.reg_read(U.UC_X86_REG_ESP)==(sp if kind==4 else sp+4+argc*4)
    if kind!=4:
        assert em.reg_read(U.UC_X86_REG_EAX)==ret
        assert em.reg_read(U.UC_X86_REG_ECX)==0x1234
        assert em.reg_read(U.UC_X86_REG_EFLAGS)&0x8d5==0x247&0x8d5
    data=bytes(em.mem_read(state,T.SIZE))
    assert struct.unpack_from("<4I",data)==(0,0,1,0)
    assert struct.unpack_from("<8I",data,T.HEADER)=={1:CREATE,2:VIEW,3:LOCK,4:COPY}[kind]

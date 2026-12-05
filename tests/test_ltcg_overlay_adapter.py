from types import SimpleNamespace as N
import pytest
from xbetune import ltcg_overlay_adapter as L,overlay_hooks as H,compact_overlay as C
from xbetune.patch import PatchError

def test_exact_group_refuses_wrong_calls_and_interior(monkeypatch):
    from xbetune import engine_experiments
    monkeypatch.setattr(L,"matches",lambda x:True)
    x=N(read_va=lambda va,n:dict((a-2,b) for a,b in L.CALLS).get(va))
    res=N(xrefs=set(),branch_destinations=set())
    monkeypatch.setattr(engine_experiments,"direct_target",lambda x,r,va:(dict(L.CALLS)[va][2:],L.SWAP))
    assert [r[0] for r in H.presentation_group(x,res,multiple=True)]==[a for a,_ in L.CALLS]
    with pytest.raises(PatchError):H.presentation_group(x,res)
    res.branch_destinations.add(L.CALLS[0][0]+1)
    with pytest.raises(PatchError):H.presentation_group(x,res,multiple=True)

def test_interrupt_clock_import_fallback():
    x=N(kernel_imports={0x11000:125,0x11004:181},
        section_of_va=lambda va:N(flags=2),read_va=lambda va,n:bytes(n))
    assert C.imports(x)==[0x11000,None,0x11004]
    x.kernel_imports[0x11008]=125
    with pytest.raises(PatchError):C.imports(x)
    x.kernel_imports.update({0x1100c:126,0x11010:127})
    assert C.imports(x)==[0x1100c,0x11010,0x11004]

def test_interrupt_clock_payload():
    import struct
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_ESP,UC_X86_REG_EAX,UC_X86_REG_EDX
    cave,target,clear,thunk,state=0x11000,0x14000,0x15000,0x16000,0x17000
    qpc,stats=0x1a000,0x1a200
    em=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32);em.mem_map(0x10000,0x10000);em.mem_map(0x30000,0x10000)
    code,_=C.blob(cave,target,clear,thunk,None,thunk+4,state,16,16,2,mode="advanced",observability=True,live_default=0)
    em.mem_write(cave,code);em.mem_write(state,C.initial_state(16,16,2,"advanced",observability=True,live_default=0))
    em.mem_write(thunk,struct.pack("<II",qpc,stats));em.mem_write(qpc,b"\xc3");em.mem_write(stats,b"\xc2\x04\x00");em.mem_write(clear,b"\xc2\x18\x00")
    tick=0
    def hook(m,a,n,user):
        if a==qpc:m.reg_write(UC_X86_REG_EAX,tick);m.reg_write(UC_X86_REG_EDX,0)
        if a==stats:m.reg_write(UC_X86_REG_EAX,0xc0000001)
        if a==clear:pytest.fail("Hidden overlay must not draw")
    em.hook_add(u.UC_HOOK_CODE,hook)
    for i in range(35):
        tick=i*333333;em.reg_write(UC_X86_REG_ESP,0x3f000);em.emu_start(cave,target,count=30000)
        assert em.reg_read(UC_X86_REG_ESP)==0x3f000
    assert struct.unpack("<I",bytes(em.mem_read(state+C.FREQ,4)))[0]==10000000

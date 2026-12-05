import struct
import pytest
from xbetune import guest_kernel as G
from xbetune.patch import PatchError

def pe():
    raw=bytearray(0x5000)
    def put(o,*v):struct.pack_into("<"+"I"*len(v),raw,o,*v)
    put(0,0x5a4d);put(60,128);put(128,0x4550,0x14c)
    put(148,224);put(152,0x10b);put(208,len(raw));put(244,1,0x300,0x100)
    put(0x310,1,400,0,0x500)
    for o in (174,324,*G.ORDINALS):put(0x500+4*(o-1),0x2000+4*o)
    struct.pack_into("<4H",raw,0x2000+4*324,1,0,5838,1)
    return raw

@pytest.mark.parametrize("case",["normal","missing","forwarded","unmapped","anchor_conflict","bad_version","bad_header"])
def test_guest_export_discovery_execution(case):
    u=pytest.importorskip("unicorn")
    from unicorn.x86_const import UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP,UC_X86_REG_ESP,UC_X86_REG_EFLAGS
    base=G.BASE;va,target,state,slot=0x11000,0x12000,0x13000,0x14000
    raw=pe();anchor=base+0x2000+4*174
    if case=="missing":struct.pack_into("<I",raw,0x500+4*(181-1),0)
    if case=="forwarded":struct.pack_into("<I",raw,0x500+4*(181-1),0x350)
    if case=="anchor_conflict":struct.pack_into("<I",raw,0x500+4*(174-1),0x2800)
    if case=="bad_version":struct.pack_into("<H",raw,0x2000+4*324,0)
    if case=="bad_header":struct.pack_into("<I",raw,60,0xfffffffc)
    m=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    m.mem_map(0x10000,0x10000);m.mem_map(0x30000,0x10000);m.mem_map(base,len(raw))
    m.mem_write(base,bytes(raw));m.mem_write(anchor,b"\xc2\x04\x00")
    m.mem_write(slot,struct.pack("<I",anchor));m.mem_write(va,G.blob(va,target,state,slot))
    checked=[]
    def hook(m,a,n,user):
        if base<=a<base+len(raw):
            assert a==anchor # no discovered services are called
            sp=m.reg_read(UC_X86_REG_ESP)
            addr=struct.unpack("<I",bytes(m.mem_read(sp+4,4)))[0];checked.append(addr)
            m.reg_write(UC_X86_REG_EAX,int(base<=addr<base+len(raw) and not (case=="unmapped" and addr==base+0x500+4*(324-1))))
            m.reg_write(UC_X86_REG_ECX,0xdeadbeef);m.reg_write(UC_X86_REG_EDX,0xfeedface)
    m.hook_add(u.UC_HOOK_CODE,hook)
    regs=(UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP)
    for i,r in enumerate(regs):m.reg_write(r,111+i)
    m.reg_write(UC_X86_REG_ESP,0x3f000);m.reg_write(UC_X86_REG_EFLAGS,0x603)
    m.emu_start(va,target,count=20000)
    assert m.reg_read(UC_X86_REG_ESP)==0x3f000
    assert tuple(m.reg_read(r) for r in regs)==tuple(range(111,118))
    assert m.reg_read(UC_X86_REG_EFLAGS)&0xcd5==0x603&0xcd5
    assert checked and all(base<=v<base+len(raw) for v in checked)
    d=G.decode(bytes(m.mem_read(state,G.STATE_BYTES)))
    if case in ("normal","missing","forwarded"):
        assert d["version"]["build"]==5838 and d["candidates"][126]==base+0x2000+4*126
        assert (181 in d["candidates"])==(case=="normal")
    else:assert d=={"status":"unavailable","version":None,"candidates":{}}

def test_workspace_probe_keeps_original_sections_and_imports(tmp_path):
    from tests.test_xploder_adapter import real_fixture,fake
    from xbetune.xbe import Xbe
    from xbetune.xploder_adapter import restore
    raw=bytearray(real_fixture())
    struct.pack_into("<II",raw,0x200c,0x80000000|174,0)
    p=tmp_path/"game.xbe";p.write_bytes(raw)
    h=tmp_path/"helper.exe";h.write_bytes(b"fixture")
    with pytest.raises(PatchError):G.prepare(p,helper=h,runner=fake)
    parent,session,meta=G.prepare(p,helper=h,runner=fake,reviewed=True)
    x=Xbe(raw);out=Xbe(session.xbe.data)
    assert out.entry_point==meta["probe_entry"] and x.entry_point!=out.entry_point
    assert out.kernel_imports==x.kernel_imports and out.thunk_addr==x.thunk_addr
    assert len(out.data)==len(raw)+32768 and p.read_bytes()==bytes(raw)
    assert out.read_va(meta["record_va"],G.STATE_BYTES)==bytes(G.STATE_BYTES)
    assert restore(parent.data,meta["workspace_journal"])==bytes(raw)
    session.rollback_all();assert session.xbe.data==parent.data

def test_decode_refuses_invalid_record():
    with pytest.raises(PatchError):G.decode(bytes(1))
    raw=bytearray(G.STATE_BYTES);struct.pack_into("<I",raw,0,2)
    with pytest.raises(PatchError):G.decode(raw)

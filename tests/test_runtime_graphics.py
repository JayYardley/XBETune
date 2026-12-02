import struct
import hashlib
from types import SimpleNamespace
import pytest
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from xbetune.xbe import Xbe
from xbetune import runtime_graphics as rg
from xbetune.patch import PatchError
from tests.synth import build, TEXT, DATA, RDATA

def test_memory_stub_branch_targets_and_tail():
    va=TEXT+0xe00; target=TEXT+0x100
    raw=rg.memory_stub(va,target,RDATA,DATA+0xf00,(1280,720,1,32768,6144))
    ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(raw,va))
    assert sum(i.size for i in ins)==len(raw)
    starts={i.address for i in ins}
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==target
    for i in ins[:-1]:
        if i.mnemonic.startswith("j"):
            assert int(i.op_str,16) in starts
    assert any(i.mnemonic=="call" for i in ins)
    assert any(i.mnemonic=="popal" or i.mnemonic=="popad" for i in ins)
    with pytest.raises(PatchError):rg.memory_stub(va,target,RDATA,DATA,(1920,1080,1,1,1))

def test_probe_digest_and_rollback():
    x=Xbe(build())
    # Add ordinal 181 in existing synthetic thunk table before terminator.
    struct.pack_into("<I",x.data,x.va_to_off(RDATA)+12,0x80000000|181)
    x=Xbe(x.data)
    call=TEXT+0xe00; cave=TEXT+0xe20; storage=DATA+0xf00
    off=x.va_to_off(call); x.data[off:off+5]=b"\xe8"+struct.pack("<i",TEXT+0x100-call-5)
    off=x.va_to_off(cave); x.data[off:off+180]=bytes(180)
    off=x.va_to_off(storage); x.data[off:off+12]=bytes(12)
    a=SimpleNamespace(funcs={},xrefs={},disasm_function=lambda va:[(call,5,"call","")])
    recs=rg.memory_recipes(x,a,call,cave,storage)
    session=rg.checked_session(x,recs)
    assert session.xbe.read_va(storage,12)==bytes(8)+b"\xff"*4
    for s in session.xbe.sections:
        if s.name in (".text",".data"):
            assert session.xbe.data[s.header_off+36:s.header_off+56]==rg.section_digest(session.xbe.section_bytes(s))
    session.rollback_all()
    assert session.xbe.data==x.data
    with pytest.raises(PatchError): rg.memory_recipes(x,a,call,cave,storage+1)

def test_expand_tail_preserves_original_and_updates_mapping():
    x=Xbe(build())
    original=bytes(x.data)
    y,va=rg.expand_tail(x,2,4096)
    assert bytes(x.data)==original
    assert va>=DATA+0x1800 and y.read_va(va,4096)==bytes(4096)
    s=y.sections[2]
    assert y.data[s.header_off+36:s.header_off+56]==hashlib.sha1(struct.pack("<I",s.raw_size)+y.section_bytes(s)).digest()
    with pytest.raises(PatchError):rg.expand_tail(x,0,4096)
    with pytest.raises(PatchError):rg.expand_tail(Xbe(original+b"x"),2,4096)

def test_reviewed_data_scalar():
    x=Xbe(build()); va=DATA+0xf00
    struct.pack_into("<I",x.data,x.va_to_off(va),100)
    a=SimpleNamespace()
    r=rg.scalar_recipe(x,a,va,100,200,"allocator","uint32")
    assert r.new==struct.pack("<I",200)
    with pytest.raises(PatchError):rg.scalar_recipe(x,a,va,101,200,"allocator","uint32")

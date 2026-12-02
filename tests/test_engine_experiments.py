import struct
from types import SimpleNamespace
import pytest
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from xbetune import engine_experiments as ex
from xbetune.runtime_graphics import checked_session
from xbetune.patch import PatchError
from xbetune.xbe import Xbe
from tests.synth import build,TEXT,DATA

def instructions(raw,va):
    ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(raw,va))
    assert sum(i.size for i in ins)==len(raw)
    return ins

def test_retry_code_two_calls_and_branch_targets():
    base=0x100000;target=0x110000
    ins=instructions(ex.retry_blob(base,target),base)
    assert sum(i.mnemonic=="call" and int(i.op_str,16)==target for i in ins)==2
    assert ins[-1].mnemonic=="ret" and int(ins[-1].op_str,0)==4
    addresses={i.address for i in ins}
    assert all(int(i.op_str,16) in addresses for i in ins if i.mnemonic.startswith("j"))

def test_clock_and_heap_stubs():
    assert ex.timing_ratio(1400,700)==(1,2)
    assert ex.timing_ratio(733,733)==(1,1)
    base=0x100000;target=0x110000
    ins=instructions(ex.clock_blob(base,target,1,2),base)
    assert ins[0].mnemonic=="call" and ins[-1].mnemonic=="ret"
    assert any(i.mnemonic=="div" for i in ins)
    ins=instructions(ex.heap_blob(base,target,0x200000,[0x210000,0x220000]),base)
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==target

def fixture(name="BinkOpen",ret="4"):
    x=Xbe(build());call=TEXT+0xe10;target=TEXT+0x100;cave=TEXT+0xe30
    off=x.va_to_off(call)
    x.data[off-5:off+5]=b"\x68"+struct.pack("<I",1024)+b"\xe8"+struct.pack("<i",target-call-5)
    pad=x.va_to_off(cave);x.data[pad:pad+200]=bytes(200)
    f=SimpleNamespace(va=target,size=16,name=name,calls=[])
    caller=SimpleNamespace(va=call-5,size=10,name=None,calls=[(call,target)])
    a=SimpleNamespace(xbe=x,funcs={target:f,call-5:caller},xrefs={},caves=[],
        disasm_function=lambda va: [(target,3,"ret",ret)] if va==target else [(call-5,5,"push","0x400"),(call,5,"call",hex(target))])
    return x,a,call,cave

def test_named_argument_patch_and_discovery():
    x,a,call,cave=fixture()
    rows,_=ex.discover(a)
    assert rows==[("FMV",call,TEXT+0x100,"BinkOpen")]
    r=ex.argument_recipe(x,a,call,0,1024,2048,"FMV")
    s=checked_session(x,[r])
    assert s.xbe.read_va(call-4,4)==struct.pack("<I",2048)
    s.rollback_all();assert s.xbe.data==x.data
    with pytest.raises(PatchError):ex.argument_recipe(x,a,call,0,1024,2048,"GPU")

def test_retry_patch_refuses_wrong_stack_abi():
    x,a,call,cave=fixture("CreateDevice")
    recs=ex.retry_recipes(x,a,call,cave)
    s=checked_session(x,recs)
    assert s.xbe.read_va(call,1)==b"\xe8"
    s.rollback_all();assert s.xbe.data==x.data
    x,a,call,cave=fixture("CreateDevice","8")
    with pytest.raises(PatchError):ex.retry_recipes(x,a,call,cave)

def test_heap_patch_and_overlap():
    x,a,call,cave=fixture()
    storage=DATA+0xf00;sources=[DATA+0xf20,DATA+0xf24]
    for v in [storage,*sources]:
        off=x.va_to_off(v);x.data[off:off+16]=bytes(16)
    recs=ex.heap_recipes(x,a,call,cave,storage,sources)
    s=checked_session(x,recs)
    assert s.xbe.read_va(storage,16)==(bytes(4)+b"\xff"*4)*2
    with pytest.raises(PatchError):ex.heap_recipes(x,a,call,cave,storage,[storage])

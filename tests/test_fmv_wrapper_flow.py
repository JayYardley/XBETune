"""Real decoded machine-code fixture; no retail code or symbols imported."""
import struct
from types import SimpleNamespace as N
import pytest
from xbetune import fmv_wrapper_flow as W,disasm as D
from xbetune.xbe import Xbe
from tests.synth import build

def fixture(shape="inline",bad=None):
    if D.capstone is None:pytest.skip("Capstone unavailable")
    raw=bytearray(build());raw[0x1000:0x2000]=bytes(4096)
    root,adapter,lock,bink=0x11000,0x11200,0x11400,0x11600
    blocks={}
    def put(va,b):
        raw[va-0x10000:va-0x10000+len(b)]=b;blocks[va]=D.disasm(b,va)
    def call(va,b,target):return b+b"\xe8"+struct.pack("<i",target-va-len(b)-5)
    prefix=bytes.fromhex("55 8bec 83ec10")
    if shape=="inline":
        b=prefix+bytes.fromhex("8d75f8 6a00 6a00 56 ff7618" if bad=="clobber" else "8d45f8 6a00 6a00 50 ff7618")
        b=call(root,b,lock)
        b+=bytes.fromhex("ff7710" if bad=="base" else "ff7618" if bad=="alias" else "ff7610")
    else:
        helper=bytes.fromhex("55 8bec 56 8b7508 6a00 6a00 ff750c ff7618")
        helper=call(adapter,helper,lock)
        helper+=bytes.fromhex("8b4d10 8b5610 8911 5e 5d c3")
        put(adapter,helper)
        b=prefix+bytes.fromhex("8d45f4 8d4df8 50 51 56")
        b=call(root,b,adapter)+bytes.fromhex("83c40c ff75f4")
    b+=bytes.fromhex("6a00 6a00 68e0010000 ff75f8 ff75fc ff7508")
    if bad=="pitch":b=b.replace(bytes.fromhex("ff75f8 ff75fc"),bytes.fromhex("ff75f4 ff75fc"))
    b=call(root,b,bink)+bytes.fromhex("83c41c c9 c3")
    put(root,b);put(lock,bytes.fromhex("c21000" if bad!="abi" else "c20c00"));put(bink,b"\xc3")
    x=Xbe(raw)
    funcs={va:N(va=va,size=sum(v[1] for v in ins),name="BinkCopyToBuffer" if va==bink else None,
                calls=[(a,D.branch_target(m,o)) for a,n,m,o in ins if m=="call"]) for va,ins in blocks.items()}
    sym=N(base="D3DSurface_LockRect",ltcg=False,sig={"conv":"stdcall","params":[{"name":k} for k in ("pThis","pLockedRect","pRect","Flags")]})
    res=N(xbe=x,funcs=funcs,symbols={lock:sym},disasm_function=lambda va:blocks[va],branch_destinations=set())
    if bad=="join":res.branch_destinations.add(next(v[0] for v in blocks[root] if v[2]=="push" and v[3]=="dword ptr [ebp - 8]"))
    return x,res

@pytest.mark.parametrize("shape",["inline","adapter"])
def test_dynamic_field_flow(shape):
    x,res=fixture(shape)
    r=W.inspect(x,res)
    assert len(r["leads"])==1 and not r["truncated"]
    row=r["leads"][0]
    assert row["shape"]==("inline_object_lock" if shape=="inline" else "object_lock_adapter")
    assert (row["surface_field_offset"],row["mode_field_offset"],row["locked_rect_frame_offset"])==(24,16,-8)
    assert not row["patch_eligible"] and not row["creation_identity_verified"]
    assert not r["physical_savings_verified"]

@pytest.mark.parametrize("bad",["base","alias","pitch","abi","join","clobber"])
def test_reject_invalid_inline(bad):
    x,res=fixture("inline",bad)
    assert not W.inspect(x,res)["leads"]

@pytest.mark.parametrize("bad",["pitch","abi","join"])
def test_reject_invalid_adapter(bad):
    x,res=fixture("adapter",bad)
    assert not W.inspect(x,res)["leads"]

def test_cancel_and_identity(monkeypatch):
    x,res=fixture()
    assert W.inspect(x,res,stopped=lambda:True)["truncated"]
    monkeypatch.setattr(W,"MAX_BYTES",1)
    r=W.inspect(x,res)
    assert r["truncated"] and not r["leads"]
    res.xbe=N(sha256=lambda:"a"*64)
    assert W.inspect(x,res)["status"]=="analysis_identity_unavailable"

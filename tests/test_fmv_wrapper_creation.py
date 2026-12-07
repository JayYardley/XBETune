"""Synthetic decoded initializer and guarded same-object copy chain."""
import struct
from types import SimpleNamespace as N
import pytest
from xbetune import fmv_wrapper_creation as R,fmv_wrapper_flow as W,disasm as D
from xbetune.xbe import Xbe
from tests.synth import build

def fixture(bad=None,selector=0,shape="inline"):
    table_mode=shape in ("table","split")
    if D.capstone is None:pytest.skip("Capstone unavailable")
    raw=bytearray(build());raw[0x1000:0x2000]=bytes(4096)
    root,init,create,view,lock,bink,adapter=range(0x11000,0x11700,0x100)
    table_va=0x12300;slot_va=0x13300
    if table_mode:
        struct.pack_into("<4I",raw,0x2300,3,1,2,9 if bad=="mapping" else 10)
        if bad=="writable":table_va=0x13340;struct.pack_into("<4I",raw,0x3340,3,1,2,10)
    blocks={}
    def put(va,b):
        raw[va-0x10000:va-0x10000+len(b)]=b;blocks[va]=D.disasm(bytes(b),va)
    def call(va,b,target):b.extend(b"\xe8"+struct.pack("<i",target-va-len(b)-5))
    def j(b,opcode):
        b.extend(bytes([opcode,0]));return len(b)-1
    def fix(b,p,t):b[p]=(t-p-1)&255
    b=bytearray.fromhex("55 8bec 56 8b7508 837d1403")
    equal=j(b,0x74)
    b.extend(bytes.fromhex("b81e000000 c7461000000000" if table_mode else "b81e000000 c7461003000000"))
    join=j(b,0xeb);fix(b,equal,len(b))
    b.extend(bytes.fromhex("b811000000 c7461003000000" if table_mode else "b811000000 c746100a000000" if bad!="mode" else "b811000000 c7461003000000"))
    fix(b,join,len(b))
    b.extend(bytes.fromhex("8d4e14 51 6a00 50 6a00 6a01 ff7510 ff750c"))
    call(init,b,create)
    b.extend(bytes.fromhex("85c0"));fail1=j(b,0x78)
    b.extend(bytes.fromhex("837e1400"));fail2=j(b,0x74)
    b.extend(bytes.fromhex("6a00 ff7614"));call(init,b,view)
    b.extend(bytes.fromhex("894618" if bad!="field" else "89461c"))
    end=j(b,0xeb);fix(b,fail1,len(b));fix(b,fail2,len(b))
    b.extend(bytes.fromhex("31c0"));fix(b,end,len(b))
    b.extend(bytes.fromhex("5e 5d c3"));put(init,b)
    b=bytearray.fromhex("55 8bec 83ec10 56 8b7508")
    b.extend(bytes([0x6a,selector]))
    b.extend(bytes.fromhex("68e0010000 6880020000 57" if bad=="object" else "68e0010000 6880020000 56"))
    call(root,b,init);b.extend(bytes.fromhex("83c410 85c0"))
    guard=j(b,0x74)
    if shape=="split":
        creator=0x11700
        c=bytearray.fromhex("55 8bec 56 8b35")+struct.pack("<I",slot_va+(4 if bad=="slot" else 0))+bytes.fromhex("85f6")
        skip=j(c,0x74);c.extend(bytes([0x6a,selector]));c.extend(bytes.fromhex("68e0010000 6880020000 56"));call(creator,c,init);c.extend(bytes.fromhex("83c410"));fix(c,skip,len(c));c.extend(bytes.fromhex("5e 5d c3"));put(creator,c)
        b=bytearray.fromhex("55 8bec 83ec10 56 8b35")+struct.pack("<I",slot_va)+bytes.fromhex("85f6")
        guard=j(b,0x74)
    if bad=="intervening":b.extend(bytes.fromhex("31f6"))
    table_guard=None
    if shape=="inline" or table_mode:
        b.extend(bytes.fromhex("8d45f8 6a00 6a00 50 ff7618"));call(root,b,lock)
        if table_mode:
            b.extend(bytes.fromhex("8b4610 83f803"));table_guard=j(b,0x7f if bad=="signed" else 0x77)
            b.extend(bytes.fromhex("8b0485")+struct.pack("<I",table_va)+b"\x50")
        else:b.extend(bytes.fromhex("ff7610"))
    else:
        helper=bytearray.fromhex("55 8bec 56 8b7508 6a00 6a00 ff750c ff7618")
        call(adapter,helper,lock);helper.extend(bytes.fromhex("8b4d10 8b5610 8911 5e 5d c3"));put(adapter,helper)
        b.extend(bytes.fromhex("8d45f4 8d4df8 50 51 56"));call(root,b,adapter)
        b.extend(bytes.fromhex("83c40c ff75f4"))
    b.extend(bytes.fromhex("6a00 6a00 68e0010000 ff75f8 ff75fc ff750c" if bad!="height" else "6a00 6a00 6880010000 ff75f8 ff75fc ff750c"))
    call(root,b,bink);b.extend(bytes.fromhex("83c41c"));fix(b,guard,len(b))
    if table_guard is not None:fix(b,table_guard,len(b))
    b.extend(bytes.fromhex("5e c9 c3"));put(root,b)
    put(create,bytes.fromhex("c21c00" if bad!="abi" else "c21800"))
    put(view,bytes.fromhex("c20800"));put(lock,bytes.fromhex("c21000"));put(bink,b"\xc3")
    x=Xbe(raw)
    names={create:("D3DDevice_CreateTexture",("Width","Height","Levels","Usage","Format","Pool","ppTexture")),
           view:("D3DTexture_GetSurfaceLevel2",("pThis","Level")),
           lock:("D3DSurface_LockRect",("pThis","pLockedRect","pRect","Flags"))}
    symbols={va:N(base=n,ltcg=False,sig={"conv":"stdcall","params":[{"name":v} for v in p]}) for va,(n,p) in names.items()}
    funcs={va:N(va=va,size=sum(v[1] for v in ins),name="BinkCopyToBuffer" if va==bink else names[va][0] if va in names else None,
                calls=[(a,D.branch_target(m,o)) for a,n,m,o in ins if m=="call"]) for va,ins in blocks.items()}
    branches={t for ins in blocks.values() for _,_,m,o in ins if m!="call" and (t:=D.branch_target(m,o)) is not None}
    res=N(xbe=x,funcs=funcs,symbols=symbols,disasm_function=lambda va:blocks[va],branch_destinations=branches,xrefs={})
    if bad=="join":
        res.branch_destinations.add(next(v[0] for v in blocks[root] if v[2]=="lea"))
    return x,res

@pytest.mark.parametrize("shape",["inline","adapter"])
@pytest.mark.parametrize("selector,fmt,conversion",[(0,0x1e,3),(3,0x11,10)])
def test_same_object_initializer_chain(shape,selector,fmt,conversion):
    x,res=fixture(selector=selector,shape=shape)
    w=W.inspect(x,res);assert len(w["leads"])==1
    r=R.inspect(x,res,w);assert len(r["links"])==1 and not r["truncated"]
    v=r["links"][0]
    assert (v["texture_field_offset"],v["mode_field_offset"],v["surface_field_offset"])==(20,16,24)
    assert (v["selected_native_format"],v["selected_decoder_conversion"])==(fmt,conversion)
    assert v["same_caller_object_argument_lead"] and v["null_return_guard_present"]
    assert not v["patch_eligible"] and not v["runtime_object_identity_verified"]
    assert not v["physical_savings_verified"] and not v["lock_success_verified"]

@pytest.mark.parametrize("bad",["mode","field","object","intervening","height","abi","join"])
def test_reject_unlinked_or_incompatible_creation(bad):
    x,res=fixture(bad)
    assert not R.inspect(x,res)["links"]

def test_budget_identity_and_incomplete_inventory(monkeypatch):
    x,res=fixture()
    assert R.inspect(x,res,stopped=lambda:True)["truncated"]
    w=W.inspect(x,res)
    monkeypatch.setattr(R,"MAX_BYTES",1)
    r=R.inspect(x,res,w);assert r["truncated"] and not r["links"]
    res.xbe=N(sha256=lambda:"a"*64)
    assert R.inspect(x,res)["status"]=="analysis_identity_unavailable"

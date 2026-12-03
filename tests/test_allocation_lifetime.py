import struct
from xbetune import allocation_lifetime as L,reports as R
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from tests.synth import build,TEXT,RDATA,DATA
from tests.test_auto_pipeline import HW

def fixture(alloc=165,release=171,between=b"\x89\xc1",push=b"\x51"):
    data=bytearray(build())
    struct.pack_into("<III",data,0x2008,0x80000000|alloc,0x80000000|release,0)
    args=(b"\x6a\x04\x6a\x00\x6a\xff\x6a\x00" if alloc==166 else b"\x6a\x00" if alloc==15 else b"")
    code=b"\x55\x8b\xec"+args+b"\x68"+struct.pack("<I",4096)
    call=TEXT+len(code);code+=b"\xff\x15"+struct.pack("<I",RDATA+8)+between+push
    free=TEXT+len(code);code+=b"\xff\x15"+struct.pack("<I",RDATA+12)+b"\x5d\xc3"
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    # Keep genuine terminal INT3 padding in the original image before analysis.
    # The stock synthetic final function ends with RET imm16 at TEXT+0x90d.
    data[0x190d:0x2000]=b"\xcc"*(0x2000-0x190d)
    data[0x3c00:0x4000]=bytes(0x400)
    x=Xbe(bytes(data));return x,Analyzer(x,symbols=False).run(),call,free

def test_real_decoded_allocator_release_pairs():
    for alloc,free,kind in ((165,171,"contiguous"),(166,171,"contiguous"),(14,17,"pool"),(15,17,"pool")):
        x,res,a,b=fixture(alloc,free)
        sites,pairs,truncated=L.inventory(x,res)
        assert (b,free) in sites and L.Pair(a,b,alloc) in pairs
        assert not truncated
        c=L.summary(x,res)["counts"]
        assert c[kind+"_pointer_pairs"]==1 and c[kind+"_release_sites"]==1

def test_refuse_unproven_pointer_flow_and_wrong_release():
    for options in ({"between":b"\x31\xc9"},{"between":b"\x89\xc1\x31\xc9"},{"between":b"\x89\xc1\x75\x00"},{"release":17},{"push":b"\x52"}):
        x,res,a,b=fixture(**options)
        assert not L.inventory(x,res)[1]
    x,res,a,b=fixture()
    res.branch_destinations.add(b)
    assert not L.inventory(x,res)[1]

def test_public_lifetime_summary_is_bounded_and_private():
    x,res,a,b=fixture()
    s=L.summary(x,res)
    value={**s,"address":a,"counts":{**s["counts"],"pointer":b}}
    m={"source_sha256":x.sha256(),"patched_sha256":"a"*64,"stage":"test","allocation_lifetime":value}
    r=R.manifest_report(m,{"outcome":"black_screen","baseline":"yes","environment":"xemu"},HW)
    assert r["allocation_lifetime"]==s
    assert R.clean_allocation_lifetime({"counts":{k:4097 for k in L.COUNT_KEYS},"truncated":False}) is None
    assert R.clean_allocation_lifetime({"counts":{**s["counts"],"pool_pointer_pairs":True},"truncated":False}) is None


def test_terminal_padding_is_not_an_occupied_function():
    from xbetune.engine_experiments import storage_check
    from xbetune.patch import PatchError
    import pytest
    x,res,_,_=fixture()
    cave=TEXT+0xd00
    assert x.read_va(cave,512)==b"\xcc"*512
    assert res.func_at(cave) is None
    assert storage_check(x,res,cave,512,exec=True)==b"\xcc"*512
    res.branch_destinations.add(cave+4)
    with pytest.raises(PatchError,match="referenced"):storage_check(x,res,cave,512,exec=True)

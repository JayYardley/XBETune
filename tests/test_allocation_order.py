import struct
from types import SimpleNamespace
from xbetune import allocation_order as O,reports
from xbetune.allocation_inventory import Lead
from xbetune.disasm import disasm
from xbetune.xbe import Xbe
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,RDATA
from tests.test_auto_pipeline import HW

def image(between=b"\x89\xc3"):
    x,_,_,_=fixture()
    p=lambda n:struct.pack("<I",n)
    first=b"\x68"+p(4*O.LARGE)+b"\xff\x15"+p(RDATA+8)
    second=b"\x68"+p(2*O.LARGE)+b"\xff\x15"+p(RDATA+8)
    code=first+between+second+b"\xc3"
    raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code
    x=Xbe(bytes(raw));a=TEXT+5;b=TEXT+len(first)+len(between)+5
    res=SimpleNamespace(funcs={TEXT:SimpleNamespace(size=len(code),kernel_calls=[(a,165,""),(b,165,"")])},
         branch_destinations=set(),disasm_function=lambda _:disasm(code,TEXT),findings=[],surface_layouts=[])
    return x,res,[Lead(a,165,"contiguous_unclassified"),Lead(b,165,"surface_link")]

def test_order_lead_and_branch_refusal():
    x,res,leads=image()
    rows,limited=O.scan(x,res,leads)
    assert not limited and rows==[O.Order(leads[0].call,leads[1].call,4*O.LARGE,2*O.LARGE,"surface_link")]
    res.branch_destinations.add(leads[1].call-5)
    assert not O.scan(x,res,leads)[0]
    for gap in (b"\x75\x00",b"\xff\x15"+struct.pack("<I",RDATA+12),b"\xc3"):
        x,res,leads=image(gap)
        assert not O.scan(x,res,leads)[0]

def test_order_summary_is_sanitized(monkeypatch):
    x,res,leads=image()
    monkeypatch.setattr(O,"inventory",lambda *_:(leads,False))
    s=O.summary(x,res)
    assert s["pairs"]==1 and s["surface_link_pairs"]==1
    assert O.clean({**s,"address":TEXT})==s
    assert O.clean({**s,"pairs":2}) is None
    r=reports.manifest_report({"source_sha256":x.sha256(),"patched_sha256":"a"*64,"stage":"test","allocation_order":s},
        {"outcome":"black_screen","baseline":"yes","environment":"xemu"},HW)
    assert r["allocation_order"]==s

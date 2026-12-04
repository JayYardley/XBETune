import struct
from types import SimpleNamespace
from xbetune import allocation_dependencies as D,allocation_order as O,reports
from xbetune.disasm import disasm
from xbetune.xbe import Xbe
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,RDATA,DATA
from tests.test_auto_pipeline import HW

def image(*,shared=False,gap=b"",store=True):
    x,_,_,_=fixture()
    p=lambda n:struct.pack("<I",n)
    call=b"\xff\x15"+p(RDATA+8)
    first=b"\x68"+p(2*O.LARGE)+call+(b"\xa3"+p(DATA+0xc00) if store else b"\x89\xc3")
    second=b"\x68"+p(4*O.LARGE)+call+b"\xa3"+p(DATA+(0xc00 if shared else 0xc04))
    code=first+gap+second+b"\xc3"
    raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code
    x=Xbe(bytes(raw));a=TEXT+5;b=TEXT+len(first)+len(gap)+5
    res=SimpleNamespace(funcs={TEXT:SimpleNamespace(size=len(code),kernel_calls=[(a,165,""),(b,165,"")])},
        branch_destinations=set(),xrefs={},disasm_function=lambda _:disasm(code,TEXT))
    return x,res,[O.Order(a,b,2*O.LARGE,4*O.LARGE,"surface_link")]

def test_narrow_dependency_audit():
    for opts,expected in (({},"local_independent_blocks"),({"shared":True},"shared_result_slot"),
        ({"gap":b"\x90"},"intervening_operations"),({"store":False},"unresolved_arguments_or_result")):
        x,res,rows=image(**opts);out,limited=D.audit(x,res,rows)
        assert not limited and out[0].status==expected
    x,res,rows=image()
    res.xrefs[rows[0].earlier+1]=[]
    assert D.audit(x,res,rows)[0][0].status=="branch_or_reference"
    res.xrefs.clear();res.branch_destinations.add(rows[0].later+6)
    assert D.audit(x,res,rows)[0][0].status=="branch_or_reference"

def test_public_summary(monkeypatch):
    x,res,rows=image();monkeypatch.setattr(O,"scan",lambda *_:(rows,False))
    s=D.summary(x,res)
    assert s["counts"]["larger_later_candidates"]==1
    assert D.clean({**s,"addresses":[TEXT]})==s
    assert D.clean({**s,"counts":{**s["counts"],"pairs":0}}) is None
    r=reports.manifest_report({"source_sha256":x.sha256(),"patched_sha256":"a"*64,"stage":"test","allocation_dependencies":s},
        {"outcome":"black_screen","baseline":"yes","environment":"xemu"},HW)
    assert r["allocation_dependencies"]==s


def test_initialization_gap_is_narrow_and_preserves_legacy_summary():
    p=lambda n:struct.pack("<I",n)
    gap=b"\xc7\x05"+p(DATA+0xc08)+p(1)
    x,res,rows=image(gap=gap)
    audits,limited=D.audit(x,res,rows)
    assert not limited and audits[0].status=="local_initialization_gap" and audits[0].gap_slots==(DATA+0xc08,)
    for other in (b"\xc7\x05"+p(DATA+0xc00)+p(1),b"\xa1"+p(DATA+0xc08),b"\x89\xc3",gap+gap):
        x,res,rows=image(gap=other)
        assert D.audit(x,res,rows)[0][0].status=="intervening_operations"
    old={"counts":dict.fromkeys(D.BASE_KEYS,0),"truncated":False}
    assert D.clean(old)==old

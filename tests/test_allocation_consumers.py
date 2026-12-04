import struct
from types import SimpleNamespace
from xbetune import allocation_consumers as C,allocation_dependencies as D,reports
from xbetune.disasm import disasm
from xbetune.xbe import Xbe
from tests.test_allocation_dependencies import image
from tests.synth import TEXT,DATA
from tests.test_auto_pipeline import HW

def test_classify_consumers_and_aliases():
    x,_,_=image()
    slot=DATA+0xc00;p=struct.pack("<I",slot)
    for code,kind in ((b"\xa1"+p+b"\x85\xc0","read_null_check"),
                      (b"\xa1"+p+b"\x89\xc1\x8b\x11","read_dereference"),
                      (b"\xa1"+p+b"\x50","read_escape"),
                      (b"\xa1"+p+b"\xa3"+struct.pack("<I",slot+4),"read_escape"),
                      (b"\xa1"+p+b"\xc3","read_unresolved"),
                      (b"\x68"+p,"address_reference"),
                      (b"\xa3"+p,"other_write")):
        raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code
        y=Xbe(bytes(raw));ins=disasm(code,TEXT)
        assert C.classify(y,ins,0,slot,set(),set())==kind
        assert C.classify(y,ins,0,slot,set(),{TEXT+1})=="unresolved_reference"

def test_indexed_summary_and_missing_reference(monkeypatch):
    x,res,rows=image()
    audits,limited=D.audit(x,res,rows)
    assert not limited and len(audits[0].slots)==2
    res.funcs[TEXT].va=TEXT
    res.func_at=lambda va:res.funcs[TEXT] if TEXT<=va<TEXT+res.funcs[TEXT].size else None
    res.xrefs[DATA+0xc00]=[TEXT+0x500]
    monkeypatch.setattr(D,"audit",lambda *_:(audits,False))
    s=C.summary(x,res)
    assert s["slots"]==2 and s["counts"]["expected_store"]==2 and s["counts"]["unresolved_reference"]==1
    assert C.clean({**s,"pointers":[DATA]})==s
    r=reports.manifest_report({"source_sha256":x.sha256(),"patched_sha256":"a"*64,"stage":"test","allocation_consumers":s},
        {"outcome":"black_screen","baseline":"yes","environment":"xemu"},HW)
    assert r["allocation_consumers"]==s

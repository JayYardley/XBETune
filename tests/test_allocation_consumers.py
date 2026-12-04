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


def test_exact_null_branch_and_release_leads():
    from tests.synth import RDATA
    x,_,_=image();slot=DATA+0xc00;p=struct.pack("<I",slot)
    for tail,kind in ((b"\x85\xc0\x74\x02\x90\xc3\xc3","read_null_branch"),
                      (b"\x85\xc0\x74\x20\x90\xc3","read_null_check"),
                      (b"\x50\xff\x15"+struct.pack("<I",RDATA+12),"read_release")):
        code=b"\xa1"+p+tail
        raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code
        y=Xbe(bytes(raw));ins=disasm(code,TEXT)
        assert C.classify(y,ins,0,slot,set(),set())==kind

def test_exact_leaf_reader_and_direct_argument_flow():
    x,_,_=image();slot=DATA+0xc00;target=TEXT+0x300
    leaf=b"\x8b\x44\x24\x04\x8b\x40\x08\xc2\x04\x00"
    code=b"\xa1"+struct.pack("<I",slot)+b"\x50"
    code+=b"\xe8"+struct.pack("<i",target-(TEXT+len(code)+5))
    raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code;raw[0x1300:0x1300+len(leaf)]=leaf
    y=Xbe(bytes(raw))
    res=SimpleNamespace(funcs={target:SimpleNamespace(size=len(leaf))},branch_destinations=set(),xrefs={},disasm_function=lambda _:disasm(leaf,target))
    resolve=lambda t:C.leaf_reader(y,res,t)
    assert resolve(target)
    assert C.classify(y,disasm(code,TEXT),0,slot,set(),set(),resolve)=="read_leaf_dereference"
    res.branch_destinations.add(target+4)
    assert not resolve(target)
    assert C.classify(y,disasm(code,TEXT),0,slot,set(),set(),resolve)=="read_escape"

def test_legacy_consumer_summary():
    old={"slots":1,"counts":dict.fromkeys(C.BASE_KINDS,0),"truncated":False}
    assert C.clean(old)==old
    assert C.clean({**old,"counts":{**old["counts"],"read_null_branch":1}}) is None


def test_failure_paths_and_false_null_test():
    from xbetune import allocation_failure_paths as F
    from tests.synth import RDATA
    x,_,_=image();slot=DATA+0xc00;p=struct.pack("<I",slot)
    def check(tail):
        code=b"\xa1"+p+tail
        raw=bytearray(x.data);raw[0x1000:0x1000+len(code)]=code
        y=Xbe(bytes(raw));ins=disasm(code,TEXT);paths=[]
        kind=C.classify(y,ins,0,slot,set(),set(),observe=lambda j:paths.extend(F.inspect(y,ins,j,set())))
        return kind,paths
    assert check(b"\x85\xc0\x74\x01\xc3\x31\xc0\xc3")==("read_null_branch",["null_constant_return","nonnull_return"])
    assert check(b"\x85\xc0\x75\x03\x31\xc0\xc3\xc3")==("read_null_branch",["null_constant_return","nonnull_return"])
    assert check(b"\x85\xc0\x74\x01\xc3\xeb\xfe")==("read_null_branch",["null_unresolved","nonnull_return"])
    assert check(b"\x85\xc0\x74\x01\xc3\xff\x35"+struct.pack("<I",slot+4)+b"\xff\x15"+struct.pack("<I",RDATA+12)+b"\xc3")==("read_null_branch",["null_cleanup_return","nonnull_return"])
    assert check(b"\xa9\x00\x00\x00\x00\x74\x01\xc3\xc3")==("read_unresolved",[])
    counts=dict.fromkeys(F.KINDS,0);counts["null_constant_return"]=counts["nonnull_return"]=1
    assert F.clean(counts,1)==counts
    assert F.clean(counts,2) is None

import struct,json,pytest
from xbetune import allocation_order_probe as O,stage_probe,reports
from xbetune.runtime_graphics import checked_session
from xbetune.xbe import Xbe
from xbetune.analysis import Analyzer
from xbetune.xbdm_reader import DebugError
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA,RDATA
from tests.test_engine_experiments import instructions

def image():
    x,_,_,_=fixture()
    raw=bytearray(x.data)
    push=lambda n:b"\x68"+struct.pack("<I",n)
    call=b"\xff\x15"+struct.pack("<I",RDATA+8)
    code=b"\x55\x8b\xec"+push(4*1048576)+call+b"\x89\xc3"+push(2*1048576)+call+b"\x5d\xc3"
    raw[0x1000:0x1100]=code+b"\xcc"*(256-len(code))
    x=Xbe(bytes(raw))
    return x,Analyzer(x,symbols=False).run(),TEXT+8,TEXT+21

def test_two_hooks_capture_and_rollback(tmp_path):
    x,res,a,b=image();cave=TEXT+0xd00;storage=DATA+0xc00
    recipes,info,_=O.build(x,res,a,b,cave,storage)
    ins=instructions(recipes[0].new,cave)
    assert sum(i.mnemonic=="call" for i in ins)==2
    session=checked_session(x,recipes)
    path=tmp_path/"order.xbe";path.write_bytes(session.xbe.data)
    d=stage_probe.descriptor(x,session.xbe,path,a,cave,storage,O.MODE,pair_info=info)
    desc=tmp_path/"order.json";desc.write_text(json.dumps(d))
    raw=struct.pack("<18I",4,0,1,4194304,0,0,2,4194304,0,0,3,2097152,0,0,4,2097152,1,0)
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            if storage<=va<storage+len(raw):return raw[va-storage:va-storage+n]
            return session.xbe.read_va(va,n)
    sample=stage_probe.capture(desc,Fake())
    assert sample["entry_counts"]==[1,1] and sample["null_counts"]==[0,1]
    r={"patched_sha256":sample["patched_sha256"]}
    assert reports.add_probe_sample(r,sample)
    assert "patched_sha256" not in r["stage_probe"]
    assert O.clean({**r["stage_probe"],"null_counts":[0,0]}) is None
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            return bytes(n) if va==b else super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError):stage_probe.capture(desc,Wrong())
    session.rollback_all();assert session.xbe.data==x.data

def test_reject_unmatched_and_uncommitted():
    for marker in (0,2):
        raw=struct.pack("<6I",1,0,marker,4096,0,0)
        with pytest.raises(DebugError):O.capture(lambda va,n:raw[va:va+n],0)

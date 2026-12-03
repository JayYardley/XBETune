import struct,json
import pytest
from xbetune import physical_pages_probe as P,stage_probe
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from xbetune.runtime_graphics import checked_session
from xbetune.patch import PatchError
from xbetune.xbdm_reader import DebugError
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA,RDATA

def image():
    x,_,_,_=fixture(165,171)
    data=bytearray(x.data);p=lambda v:struct.pack("<I",v)
    struct.pack_into("<II",data,0x2010,0x80000000|181,0)
    buf=DATA+0xc00
    code=b"\x55\x8b\xec\xc7\x05"+p(buf)+p(36)+b"\x68"+p(buf)+b"\xff\x15"+p(RDATA+16)+b"\x5d\xc3"
    data[0x1000:0x1100]=code+b"\xcc"*(0x100-len(code))
    x=Xbe(bytes(data));return x,Analyzer(x,symbols=False).run(),TEXT+18

def test_export_capture_and_rollback(tmp_path):
    x,res,call=image();cave=TEXT+0xd00;storage=DATA+0xe00
    old,pad,code,info=P.layout(x,res,call,cave,storage)
    assert code.startswith(b"\xff\x74\x24\x04\xff\x15") and code.endswith(b"\x61\x9d\xc2\x04\x00")
    session=checked_session(x,P.recipes(x,res,call,cave,storage))
    out=tmp_path/"pages.xbe";out.write_bytes(session.xbe.data)
    d=stage_probe.descriptor(x,session.xbe,out,call,cave,storage,"physical_pages",pair_info=info)
    path=tmp_path/"pages.xbe.xbetune-probe.json";path.write_text(json.dumps(d))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if va==storage:return struct.pack("<6I",0,0,12,16384,2048,1024)
            return session.xbe.read_va(va,n)
    s=stage_probe.capture(path,Fake())
    assert s["successful_queries"]==12 and s["available_pages"]==2048
    assert s["minimum_observed_available_pages"]==1024 and s["source_sha256"]==x.sha256()
    session.rollback_all();assert session.xbe.data==x.data
    res.branch_destinations.add(call-1)
    with pytest.raises(PatchError):P.recipes(x,res,call,cave,storage)

def test_faults_and_bounds():
    assert P.summarize(bytes(24))["available_pages"] is None
    assert P.summarize(struct.pack("<6I",0,1,3,16384,2048,1024))["available_pages"] is None
    for raw in ((1,0,1,16384,2048,1024),(0,8,1,16384,2048,1024),(0,0,1,16384,2048,4096),(0,0,1,16384,16385,0)):
        with pytest.raises(DebugError):P.summarize(struct.pack("<6I",*raw))

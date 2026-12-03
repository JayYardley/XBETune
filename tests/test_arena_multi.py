import struct,json
import pytest
from xbetune import arena_multi as M,stage_probe,reports
from xbetune.xbe import Xbe
from xbetune.analysis import Analyzer
from xbetune.runtime_graphics import checked_session
from xbetune.patch import PatchError
from xbetune.xbdm_reader import DebugError
from tests.test_arena_capacity import image
from tests.synth import TEXT,DATA

def two_writers():
    x,_=image()
    data=bytearray(x.data)
    data[0x1200:0x1300]=data[0x1100:0x1200]
    x=Xbe(bytes(data))
    return x,Analyzer(x,symbols=False).run()

def test_multi_writer_group_capture_and_rollback(tmp_path):
    x,res=two_writers()
    a,pairs=M.groups(x,res)[0]
    assert len(pairs)==2
    first=pairs[0][0];cave=TEXT+0xd00;storage=DATA+0xe00
    code,hooks,pad,info=M.layout(x,res,first,cave,storage)
    recipes=M.recipes(x,res,first,cave,storage)
    assert len(recipes)==3 and len({r.group for r in recipes})==1
    with pytest.raises(PatchError):checked_session(x,recipes[:-1])
    s=checked_session(x,recipes)
    output=tmp_path/"multi.xbe";output.write_bytes(s.xbe.data)
    d=stage_probe.descriptor(x,s.xbe,output,first,cave,storage,"arena_multi",pair_info=info)
    p=tmp_path/"multi.xbe.xbetune-probe.json";p.write_text(json.dumps(d))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if va==storage:return struct.pack("<7I",0,0,15,3072,0x200000,15,0)
            return s.xbe.read_va(va,n)
    sample=stage_probe.capture(p,Fake())
    assert sample["peak_observed_bytes"]==3072 and sample["observed_writers"]==1
    report={"patched_sha256":sample["patched_sha256"],"baseline":"yes"}
    assert reports.add_probe_sample(report,{**sample,"base":0x200000,"writers":pairs})
    assert "base" not in report["stage_probe"] and "writers" not in report["stage_probe"]
    assert not reports.add_probe_sample(report,{**sample,"writer_observations":[14,0]})
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            return bytes(n) if va==pairs[1][1] else super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError):stage_probe.capture(p,Wrong())
    s.rollback_all();assert s.xbe.data==x.data
    res.branch_destinations.add(pairs[1][0])
    assert not M.groups(x,res)

def test_faults_and_counts():
    sample=M.summarize(struct.pack("<7I",0,1,9,1024,0x200000,5,4),4096,2)
    assert sample["peak_observed_bytes"] is None and sample["observed_writers"]==2
    with pytest.raises(DebugError):M.summarize(struct.pack("<7I",0,0,9,1024,0x200000,5,3),4096,2)

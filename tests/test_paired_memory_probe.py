import json,struct
import pytest
from xbetune import paired_memory_probe as P,stage_probe,reports,allocation_probe as A
from xbetune.runtime_graphics import checked_session
from xbetune.xbdm_reader import DebugError
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA

@pytest.mark.parametrize("ordinal,release",[(165,171),(166,171),(14,17),(15,17)])
def test_pair_export_and_capture(tmp_path,ordinal,release):
    x,res,call,free=fixture(ordinal,release)
    cave=TEXT+0xe30;storage=DATA+0xf00
    # Reserve synthetic padding; the original analyzer still identifies only real functions.
    for va,n in ((cave,200),(storage,20)):
        off=x.va_to_off(va);x.data[off:off+n]=bytes(n)
    # Cave candidates in this synthetic image are not part of a discovered function.
    recs=P.recipes(x,res,call,cave,storage)
    assert len(recs)==3 and len({r.group for r in recs})==1
    s=checked_session(x,recs)
    out=tmp_path/"paired.xbe";out.write_bytes(s.xbe.data)
    info=P.layout(x,res,call,cave,storage)[4]
    d=stage_probe.descriptor(x,s.xbe,out,call,cave,storage,"memory_pair",pair_info=info)
    p=tmp_path/"paired.xbe.xbetune-probe.json";p.write_text(json.dumps(d))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if va==storage:return struct.pack("<IIIII",5,4096,5,1,3)
            return s.xbe.read_va(va,n)
    sample=stage_probe.capture(p,Fake())
    assert sample["release_entries"]==3 and sample["null_returns"]==1
    r={"patched_sha256":sample["patched_sha256"],"baseline":"yes","outcome":"black_screen"}
    assert reports.add_probe_sample(r,{**sample,"pointer":1234})
    assert "pointer" not in r["stage_probe"]
    assert r["stage_probe"]["release_entries"]==3
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            if va==free:return bytes(n)
            return super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError,match="release hook"):stage_probe.capture(p,Wrong())
    s.rollback_all();assert s.xbe.data==x.data

def test_release_wrapper_and_pool_cleanup():
    from tests.test_engine_experiments import instructions
    b=P.release_blob(0x12000,0x13000)
    ins=instructions(b,0x11000)
    assert [i.mnemonic for i in ins]==["pushfd","lock inc","popfd","jmp"]
    assert A.blob(0x11000,0x12000,0x13000,15).endswith(b"\xc2\x08\x00")

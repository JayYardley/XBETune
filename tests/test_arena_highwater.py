import json,struct
import pytest
from xbetune import arena_highwater as H,stage_probe,reports
from xbetune.runtime_graphics import checked_session
from xbetune.patch import PatchError
from xbetune.xbdm_reader import DebugError
from tests.test_arena_capacity import image
from tests.test_engine_experiments import instructions
from tests.synth import TEXT,DATA

def test_export_capture_and_rollback(tmp_path):
    x,res=image()
    store,bump,a=next(H.writers(x,res))
    cave,storage=TEXT+0xd00,DATA+0xe00
    old,pad,blob,info=H.layout(x,res,store,cave,storage)
    ins=instructions(blob,cave)
    assert blob[:5]==old
    assert ins[-1].mnemonic=="jmp" and int(ins[-1].op_str,16)==store+5
    assert any(i.mnemonic=="xchg" for i in ins)
    assert ins[-3].mnemonic=="popal" or ins[-3].mnemonic=="popad"
    session=checked_session(x,H.recipes(x,res,store,cave,storage))
    out=tmp_path/"highwater.xbe";out.write_bytes(session.xbe.data)
    d=stage_probe.descriptor(x,session.xbe,out,store,cave,storage,"arena_highwater",pair_info=info)
    p=tmp_path/"highwater.xbe.xbetune-probe.json";p.write_text(json.dumps(d))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if va==storage:return struct.pack("<5I",0,0,1000,3072,0x200000)
            return session.xbe.read_va(va,n)
    s=stage_probe.capture(p,Fake())
    assert s["observations"]==1000 and s["peak_observed_bytes"]==3072
    report={"patched_sha256":s["patched_sha256"],"baseline":"yes","outcome":"black_screen"}
    assert reports.add_probe_sample(report,{**s,"base":0x200000})
    assert "base" not in report["stage_probe"]
    assert not reports.add_probe_sample(report,{**s,"peak_observed_bytes":4097})
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            return bytes(n) if va==bump else super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError,match="arena code"):stage_probe.capture(p,Wrong())
    session.rollback_all();assert session.xbe.data==x.data
    res.branch_destinations.add(store)
    with pytest.raises(PatchError):H.recipes(x,res,store,cave,storage)

def test_invalidated_and_empty_samples():
    for flag in (1,2,4,8):
        s=H.summarize(struct.pack("<5I",0,flag,3,1024,0x200000),4096)
        assert s["peak_observed_bytes"] is None and s["minimum_observed_remaining_bytes"] is None
    assert H.summarize(bytes(20),4096)["peak_observed_bytes"] is None
    for values in ((1,0,1,256,0x200000),(0,16,1,256,0x200000),(0,0,1,4097,0x200000)):
        with pytest.raises(DebugError):H.summarize(struct.pack("<5I",*values),4096)

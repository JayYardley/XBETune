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
    # The fixture reserves terminal INT3 and writable zero storage before analysis.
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


def test_pointer_slot_lead_can_be_instrumented_and_captured(tmp_path):
    from tests.test_heap_inventory import image
    from xbetune import memory_ledger as L
    from tests.test_memory_ledger import header
    x,res,_,_=image(alloc=165,free=171,forward=True)
    pairs,kinds=P.candidate_pairs(x,res)
    pair=next(p for p in pairs if kinds[p].startswith("pointer-slot lead"))
    assert pair.ordinal==165
    assert P.pair_for(x,res,pair.allocation)==pair
    cave=TEXT+0xd00;storage=DATA+0xe00
    s=checked_session(x,P.recipes(x,res,pair.allocation,cave,storage,trace="ledger"))
    out=tmp_path/"anchor.xbe";out.write_bytes(s.xbe.data)
    info=P.layout(x,res,pair.allocation,cave,storage,trace="ledger")[4]
    d=stage_probe.descriptor(x,s.xbe,out,pair.allocation,cave,storage,"memory_ledger",pair_info=info)
    desc=tmp_path/"anchor.xbe.xbetune-probe.json";desc.write_text(json.dumps(d))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            if va==storage and n==L.HEADER_BYTES:
                return header(seq=3,alloc=2,null=0,free=1,matched=1,live=1,current=4096,peak=8192)
            return s.xbe.read_va(va,n)
    sample=stage_probe.capture(desc,Fake())
    assert sample["live_allocations"]==1 and sample["matched_releases"]==1
    assert sample["observed_current_requested_bytes"]==4096 and sample["observed_peak_requested_bytes"]==8192
    s.rollback_all();assert s.xbe.data==x.data

def test_anchor_probe_rejects_ambiguous_or_incomplete_leads(monkeypatch):
    from tests.test_heap_inventory import image
    from xbetune import heap_inventory as H
    for options in ({"duplicate":True,"free":171},{"free":17}):
        x,res,_,_=image(alloc=165,forward=True,**options)
        assert not any(k.startswith("pointer-slot lead") for k in P.candidate_pairs(x,res)[1].values())
    x,res,_,_=image(alloc=165,free=171,forward=True)
    anchors,tags,_=H.scan(x,res)
    monkeypatch.setattr(H,"scan",lambda *_:(anchors,tags,True))
    assert not any(k.startswith("pointer-slot lead") for k in P.candidate_pairs(x,res)[1].values())

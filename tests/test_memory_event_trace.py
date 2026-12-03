import struct,json
import pytest
from xbetune import memory_event_trace as T, paired_memory_probe as P,stage_probe,reports
from xbetune.runtime_graphics import checked_session
from xbetune.xbdm_reader import DebugError
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA

def records(*events):
    return b"".join(struct.pack("<IIII",k,p,n,0) for k,p,n in events)

def test_trace_matches_reused_pointer_and_requested_bytes():
    raw=records((1,0x10000,100),(1,0x20000,200),(2,0x10000,0),(1,0x10000,50),(1,0,99),(2,0x20000,0))
    s=T.summarize(raw,6,False)
    assert s["observed_peak_requested_bytes"]==300 and s["observed_current_requested_bytes"]==50
    assert s["null_returns"]==1 and s["matched_releases"]==2
    report={"patched_sha256":"a"*64}
    sample={"schema":"xbetune-stage-sample-v1","patched_sha256":"a"*64,"mode":"memory_trace","allocator_ordinal":165,**s,"pointer":0x10000}
    assert reports.add_probe_sample(report,sample)
    assert "pointer" not in report["stage_probe"]
    assert not reports.add_probe_sample(report,{**sample,"observed_current_requested_bytes":301})
    assert not reports.add_probe_sample(report,{**sample,"patched_sha256":"b"*64})

def test_invalid_and_incomplete_traces():
    for raw in (records((2,0x10000,0)),records((1,0x10000,1),(1,0x10000,2))):
        s=T.summarize(raw,len(raw)//16,False)
        assert s["observed_current_requested_bytes"] is None and s["observed_peak_requested_bytes"] is None
    raw=records(*[(1,0,1)]*T.CAPACITY)
    assert T.summarize(raw,T.CAPACITY,True)["observed_peak_requested_bytes"] is None
    with pytest.raises(DebugError):T.summarize(bytes(16),1,False)
    with pytest.raises(DebugError):T.header(struct.pack("<II",33,0))
    h=iter([struct.pack("<II",1,0),struct.pack("<II",2,0)])
    def read(va,n):return next(h) if n==8 else records((1,0x10000,5))
    with pytest.raises(DebugError,match="changed"):T.capture(read,0x13000)

@pytest.mark.parametrize("ordinal,free_ordinal",[(165,171),(166,171),(14,17),(15,17)])
def test_instrumented_trace_capture(tmp_path,ordinal,free_ordinal):
    x,res,call,free=fixture(ordinal,free_ordinal)
    cave=TEXT+0xd00;storage=DATA+0xc00
    for va,n in ((cave,512),(storage,T.SAMPLE_BYTES)):
        off=x.va_to_off(va);x.data[off:off+n]=bytes(n)
    recs=P.recipes(x,res,call,cave,storage,trace=True)
    s=checked_session(x,recs)
    output=tmp_path/"trace.xbe";output.write_bytes(s.xbe.data)
    d=stage_probe.descriptor(x,s.xbe,output,call,cave,storage,"memory_trace",pair_info=P.layout(x,res,call,cave,storage,trace=True)[4])
    path=tmp_path/"trace.xbe.xbetune-probe.json";path.write_text(json.dumps(d))
    data=struct.pack("<II",2,0)+records((1,0x10000,4096),(2,0x10000,0))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if storage<=va<storage+len(data):return data[va-storage:va-storage+n]
            return s.xbe.read_va(va,n)
    sample=stage_probe.capture(path,Fake())
    assert sample["observed_peak_requested_bytes"]==4096 and sample["observed_current_requested_bytes"]==0
    assert sample["allocator_ordinal"]==ordinal
    class Wrong(Fake):
        def read_probe_bytes(self,va,n,regions):
            return bytes(n) if va==free else super().read_probe_bytes(va,n,regions)
    with pytest.raises(DebugError,match="release hook"):stage_probe.capture(path,Wrong())
    s.rollback_all();assert s.xbe.data==x.data

def test_wrapper_abi_and_bounded_atomic_slot_reservation():
    from tests.test_engine_experiments import instructions
    b=T.wrapper(0x11000,0x12000,0x13000,5,1)
    ins=instructions(b,0x11000)
    assert sum(i.mnemonic=="push" and i.op_str=="dword ptr [esp + 0x14]" for i in ins)==5
    assert any("cmpxchg" in i.mnemonic for i in ins)
    assert b.endswith(b"\x61\x9d\xc2\x14\x00")

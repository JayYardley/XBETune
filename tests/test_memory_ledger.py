import json,struct
import pytest
from xbetune import memory_ledger as L, paired_memory_probe as P,stage_probe,reports
from xbetune.runtime_graphics import checked_session
from xbetune.xbdm_reader import DebugError
from tests.test_allocation_lifetime import fixture
from tests.synth import TEXT,DATA

def header(*,lock=0,fault=0,seq=200,alloc=100,null=1,free=100,matched=99,live=0,current=0,peak=4096,lo=123,hi=1):
    return struct.pack("<12I",lock,fault,seq,alloc,null,free,matched,live,current,peak,lo,hi)

def test_summary_and_privacy():
    # A healthy ledger is not limited to 32 events.
    raw=header(seq=201,alloc=101,free=100,matched=100,null=1)
    s=L.summarize(raw)
    assert s["events"]==201 and s["observed_peak_requested_bytes"]==4096
    assert s["longest_completed_tsc_ticks"]==(1<<32)+123
    report={"patched_sha256":"a"*64}
    sample={"schema":"xbetune-stage-sample-v1","patched_sha256":"a"*64,"mode":"memory_ledger","allocator_ordinal":165,**s,"pointer":0x10000}
    assert reports.add_probe_sample(report,sample)
    assert "pointer" not in report["stage_probe"]
    assert not reports.add_probe_sample(report,{**sample,"observed_current_requested_bytes":1})
    assert not reports.add_probe_sample(report,{**sample,"fault_flags":8})
    with pytest.raises(DebugError):L.summarize(header(lock=1))

def test_faults_and_unstable_capture():
    for flag in L.FAULTS:
        s=L.summarize(header(fault=flag))
        assert s["observed_current_requested_bytes"] is None
        assert s["observed_peak_requested_bytes"] is None
        assert s["longest_completed_tsc_ticks"] is None
    with pytest.raises(DebugError):L.summarize(header(fault=128))
    with pytest.raises(DebugError):L.summarize(header())
    snapshots=iter((header(fault=8),header(fault=9)))
    with pytest.raises(DebugError,match="changed"):L.capture(lambda va,n:next(snapshots),0x13000)

@pytest.mark.parametrize("ordinal,free_ordinal",[(165,171),(166,171),(14,17),(15,17)])
def test_export_and_capture(tmp_path,ordinal,free_ordinal):
    x,res,call,free=fixture(ordinal,free_ordinal)
    cave=TEXT+0xd00;storage=DATA+0xc00
    for va,n in ((cave,512),(storage,L.SAMPLE_BYTES)):
        off=x.va_to_off(va);x.data[off:off+n]=bytes(n)
    s=checked_session(x,P.recipes(x,res,call,cave,storage,trace="ledger"))
    output=tmp_path/"ledger.xbe";output.write_bytes(s.xbe.data)
    d=stage_probe.descriptor(x,s.xbe,output,call,cave,storage,"memory_ledger",pair_info=P.layout(x,res,call,cave,storage,trace="ledger")[4])
    path=tmp_path/"ledger.xbe.xbetune-probe.json";path.write_text(json.dumps(d))
    raw=header(seq=201,alloc=101,free=100,matched=100,null=1)
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if storage<=va<storage+L.SAMPLE_BYTES:
                assert va==storage and n==L.HEADER_BYTES
                return raw
            return s.xbe.read_va(va,n)
    sample=stage_probe.capture(path,Fake())
    assert sample["observed_peak_requested_bytes"]==4096 and sample["allocator_ordinal"]==ordinal
    s.rollback_all();assert s.xbe.data==x.data

def test_machine_code_abi_and_branches():
    from tests.test_engine_experiments import instructions
    for n,kind in ((1,1),(2,1),(5,1),(1,2)):
        b=L.wrapper(0x12000,0x13000,n,kind)
        ins=instructions(b,0x11000)
        addresses={i.address for i in ins}
        assert all(int(i.op_str,16) in addresses for i in ins if i.mnemonic.startswith("j"))
        assert sum(i.mnemonic=="push" for i in ins)==n
        assert sum(i.mnemonic=="rdtsc" for i in ins)==1
        assert any(i.mnemonic=="xchg" for i in ins)
        assert b.endswith(b"\x61\x9d\xc2"+struct.pack("<H",4*n))

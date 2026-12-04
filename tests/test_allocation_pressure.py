import json,struct
import pytest
from xbetune import allocation_pressure as A,stage_probe,reports
from xbetune.analysis import Analyzer
from xbetune.xbe import Xbe
from xbetune.xbdm_reader import DebugError
from xbetune.patch import PatchError
from xbetune.runtime_graphics import checked_session
from tests.test_allocation_lifetime import fixture
from tests.test_engine_experiments import instructions
from tests.synth import TEXT,DATA,RDATA

def raw(state=2,size=6*1024*1024,status=0,total=16384,available=1024,ordinal=166):
    args=(0,0x03ffffff,4096,4) if ordinal==166 else (0,0,0,0)
    return struct.pack("<13I",state,size,*args,status,total,available,0,0,0,0)

@pytest.mark.parametrize("ordinal,n",[(165,1),(166,5)])
def test_first_failure_wrapper_and_capture(tmp_path,ordinal,n):
    x,_,call,_=fixture(ordinal,171)
    data=bytearray(x.data);struct.pack_into("<II",data,0x2010,0x80000000|181,0)
    x=Xbe(bytes(data));res=Analyzer(x,symbols=False).run()
    cave=TEXT+0xd00;storage=DATA+0xc00
    b=A.blob(cave,RDATA+8,RDATA+16,storage,ordinal)
    ins=instructions(b,cave)
    assert sum(i.mnemonic=="call" for i in ins)==2
    assert sum(i.mnemonic=="push" and i.op_str==f"dword ptr [esp + {hex(n*4)}]" for i in ins)==n or n==1
    assert any("cmpxchg" in i.mnemonic for i in ins)
    assert b.endswith(b"\x61\x9d\xc2"+struct.pack("<H",4*n))
    assert all(int(i.op_str,16) in {j.address for j in ins} for i in ins if i.mnemonic.startswith("j"))
    session=checked_session(x,A.recipes(x,res,call,cave,storage))
    output=tmp_path/"pressure.xbe";output.write_bytes(session.xbe.data)
    d=stage_probe.descriptor(x,session.xbe,output,call,cave,storage,"allocation_pressure")
    p=tmp_path/"pressure.xbe.xbetune-probe.json";p.write_text(json.dumps(d))
    class Fake:
        def readable_regions(self):return []
        def read_probe_bytes(self,va,n,regions):
            assert n<=64
            if va==storage:return raw(ordinal=ordinal)
            return session.xbe.read_va(va,n)
    s=stage_probe.capture(p,Fake())
    assert s["classification"]=="post_failure_aggregate_shortfall" and s["available_pages"]==1024
    report={"patched_sha256":s["patched_sha256"],"baseline":"yes","outcome":"black_screen"}
    assert reports.add_probe_sample(report,{**s,"pointer":0x12345678})
    cleaned=report["stage_probe"]
    assert not {"lowest_physical","highest_physical","pointer","protect"}&cleaned.keys()
    assert cleaned["physical_window_bytes"]==(64*1024*1024 if ordinal==166 else None)
    assert "fewer" in " ".join(reports.advice(report))
    assert not reports.add_probe_sample(report,{**s,"classification":"fragmented"})
    assert not reports.add_probe_sample(report,{**s,"patched_sha256":"b"*64})
    session.rollback_all();assert session.xbe.data==x.data

def test_refusals_and_unknown_fragmentation():
    assert A.summarize(bytes(A.SAMPLE_BYTES),166)["failure_observed"] is False
    assert A.summarize(raw(available=2048),166)["classification"]=="aggregate_sufficient_cause_unknown"
    assert A.summarize(raw(status=0xc0000001,total=0,available=0),166)["classification"]=="statistics_unavailable"
    assert A.summarize(raw(size=0),166)["classification"]=="zero_size_request"
    for bad in (raw(state=1),raw(state=3),raw(total=0),raw(available=16385),raw(status=1)):
        with pytest.raises(DebugError):A.summarize(bad,166)
    x,res,call,_=fixture()
    with pytest.raises(PatchError,match="MmQueryStatistics"):A.recipes(x,res,call,TEXT+0xd00,DATA+0xc00)


def test_request_constraints_are_separate_from_aggregate_pressure():
    from xbetune import failure_diagnosis as D
    s=A.summarize(struct.pack("<13I",2,6*1048576,0,4*1048576-1,4096,4,0,16384,2048,0,0,0,0),166)
    assert s["classification"]=="aggregate_sufficient_cause_unknown"
    assert s["constraint_class"]=="request_exceeds_window"
    c=reports.clean_allocation_pressure({**s,"mode":"allocation_pressure","allocator_ordinal":166})
    assert c["window_upper_bound_bytes"]==4*1048576
    assert reports.clean_allocation_pressure(c)==c
    assert reports.clean_allocation_pressure({**c,"constraint_class":"window_not_disproven"}) is None
    result=D.classify({"baseline":"yes","outcome":"black_screen","stage_probe":c})
    assert result["code"]=="contiguous_request_constraint" and not result["memory_priority"]
    assert A.constraint_summary(4096,0,4096)["constraint_class"]=="empty_or_reversed_window"
    assert A.constraint_summary(4096,8192,3)["constraint_class"]=="non_power_of_two_alignment"
    assert A.constraint_summary(4097,8191,4096)["constraint_class"]=="request_exceeds_window"
    assert A.constraint_summary(4096,8192,4096)["constraint_class"]=="window_not_disproven"

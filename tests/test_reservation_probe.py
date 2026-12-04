import struct
import pytest
from xbetune import allocation_reorder as O,allocation_dependencies as D,reservation_probe as P,stage_probe,reports as R
from xbetune.runtime_graphics import checked_session
from xbetune.xbdm_reader import DebugError
from xbetune.failure_diagnosis import classify
from tests.test_allocation_dependencies import image
from tests.synth import TEXT,DATA
from tests.test_auto_pipeline import HW

def sample(**counts):
    return {"mode":P.MODE,**dict.fromkeys(P.KEYS,0),**counts}

def test_counter_classification_and_privacy():
    for counts,expected in (
        ({}, "not_reached"),
        (dict(entered=1,early_success=1),"incomplete"),
        (dict(entered=1,early_success=1,reserved_a_success=1,completed_reserved=1),"reserved_both"),
        (dict(entered=1,early_success=1,reserved_a_null=1,completed_reserved=1),"failure_shifted_to_earlier"),
        (dict(entered=1,early_null=1,fallback_a_success=1,fallback_b_null=1,completed_fallback=1),"fallback_allocation_failed"),
        (dict(entered=1,early_null=1,fallback_a_success=1,fallback_b_success=1,completed_fallback=1),"fallback_both")):
        v=sample(**counts);raw=struct.pack("<"+"I"*len(P.KEYS),*(v[k] for k in P.KEYS))
        clean=P.capture(lambda va,n:raw[va:va+n],0)
        assert clean["classification"]==expected and P.clean({**clean,"pointer":0x12345678})==clean
        assert P.clean({**clean,"classification":"other"}) is None
    assert P.clean(sample(entered=1,early_null=2)) is None
    assert P.clean(sample(entered=1,early_success=1,completed_reserved=1)) is None

def test_measured_wrapper_and_descriptor(monkeypatch,tmp_path):
    from tests.test_engine_experiments import instructions
    x,res,rows=image();audits,_=D.audit(x,res,rows);a=audits[0]
    monkeypatch.setattr(D,"audit",lambda *_:(audits,False))
    res.funcs[TEXT].va=TEXT;res.func_at=lambda va:res.funcs[TEXT] if TEXT<=va<TEXT+res.funcs[TEXT].size else None
    info={};storage=DATA+0xd00;cave=TEXT+0xd00
    edits=O.build(x,res,a.earlier,a.later,(2*1048576,4*1048576),cave,observe=True,storage=storage,details=info)
    assert all(len(r.new)<=64 for r in edits)
    session=checked_session(x,edits);out=tmp_path/"default.xbe";out.write_bytes(session.xbe.data)
    d=stage_probe.descriptor(x,session.xbe,out,info["call"],cave,storage,P.MODE,pair_info=info)
    hook,stub=P.validate(session.xbe,d)
    ins=instructions(stub,cave)
    assert sum(i.mnemonic=="call" for i in ins)==4
    assert session.xbe.read_va(storage,P.SAMPLE_BYTES)==bytes(P.SAMPLE_BYTES)
    assert all(i.mnemonic!="call" or "[0x" in i.op_str for i in ins)
    with pytest.raises(DebugError):P.validate(session.xbe,{**d,"storage":storage+4})
    with pytest.raises(DebugError):P.validate(session.xbe,{**d,"first_block":d["later_block"]})
    session.rollback_all();assert session.xbe.data==x.data

def test_report_and_shifted_failure():
    v=sample(entered=1,early_success=1,reserved_a_null=1,completed_reserved=1)
    report=R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"stage":"allocation-order-diagnostic"},{"baseline":"yes","environment":"original_xbox","outcome":"freeze"},HW)
    assert R.add_probe_sample(report,{"schema":"xbetune-stage-sample-v1","patched_sha256":"b"*64,**v})
    assert classify(report)["code"]=="reservation_shifted_failure"
    assert not R.add_probe_sample(report,{"schema":"xbetune-stage-sample-v1","patched_sha256":"c"*64,**v})


def test_recovery_counters_and_invalid_release():
    v=sample(entered=1,early_success=1,reserved_a_null=1,release_attempted=1,release_returned=1,fallback_a_success=1,fallback_b_success=1,completed_fallback=1)
    s=P.clean(v);assert s["classification"]=="recovery_both" and s["complete"]
    assert P.clean({**v,"release_returned":2}) is None
    assert P.clean({**v,"completed_reserved":1}) is None
    incomplete=sample(entered=1,early_success=1,reserved_a_null=1,release_attempted=1,release_returned=0)
    assert P.clean(incomplete)["classification"]=="incomplete"
    assert P.clean({**v,"release_returned":0}) is None

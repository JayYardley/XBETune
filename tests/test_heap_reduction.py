import pytest
from xbetune import heap_reduction as H

M=H.MIB
IDENT={"source_sha256":"a"*64,"patched_sha256":"b"*64,"capacity_bytes":32*M,"writer_count":2}

def evidence(cap=32*M,peak=12*M):
    return {stage:{"schema":"xbetune-stage-sample-v1","mode":"arena_multi","patched_sha256":"b"*64,
        "utc":f"2026-01-01T00:00:0{i}+00:00","capacity_bytes":cap,"fault_flags":0,
        "observations":2*(i+1),"writer_count":2,"writer_observations":[i+1,i+1],"observed_writers":2,
        "peak_observed_bytes":peak,"minimum_observed_remaining_bytes":cap-peak}
        for i,stage in enumerate(H.STAGES)}

def test_conservative_plan():
    p=H.plan(IDENT,evidence(),attested=True)
    assert p["status"]=="review_only"
    assert p["nominal_capacity_reduction_bytes"]==4*M
    assert p["proposed_test_capacity_bytes"]==28*M
    assert p["retained_headroom_bytes"]==3*M
    assert p["remaining_estimated_video_delta_bytes"]>0
    assert "No patch generated" in p["warning"]
    assert "review only" in H.describe(p)
    assert H.plan(IDENT,evidence(peak=31*M),attested=True)["status"]=="no_reduction_candidate"

@pytest.mark.parametrize("change",[
    {"patched_sha256":"c"*64},{"fault_flags":1},{"utc":"2026-01-01T00:00:00+00:00"},
    {"observations":2,"writer_observations":[1,1]},{"peak_observed_bytes":0,"minimum_observed_remaining_bytes":32*M},
    {"observed_writers":1,"writer_observations":[8,0]},
])
def test_refuse_inconsistent_checkpoint(change):
    e=evidence();e[H.STAGES[-1]].update(change)
    with pytest.raises(ValueError):H.plan(IDENT,e,attested=True)

def test_unobserved_writer_and_attestation():
    e=evidence()
    for i,s in enumerate(e.values()):
        s.update(writer_observations=[2*(i+1),0],observed_writers=1)
    with pytest.raises(ValueError,match="not exercised"):H.plan(IDENT,e,attested=True)
    with pytest.raises(ValueError,match="Confirm"):H.plan(IDENT,e)
    e.pop(H.STAGES[0])
    with pytest.raises(ValueError,match="checkpoint"):H.plan(IDENT,e,attested=True)

def test_reproduce_exact_instrumented_file(tmp_path):
    import json
    from xbetune import arena_multi,stage_probe
    from xbetune.runtime_graphics import checked_session
    from tests.test_arena_multi import two_writers
    from tests.synth import TEXT,DATA
    x,res=two_writers()
    a,pairs=arena_multi.groups(x,res)[0]
    call,cave,storage=pairs[0][0],TEXT+0xd00,DATA+0xe00
    _,_,_,info=arena_multi.layout(x,res,call,cave,storage)
    s=checked_session(x,arena_multi.recipes(x,res,call,cave,storage))
    output=tmp_path/"multi.xbe";output.write_bytes(s.xbe.data)
    d=stage_probe.descriptor(x,s.xbe,output,call,cave,storage,"arena_multi",pair_info=info)
    path=tmp_path/"multi.xbe.xbetune-probe.json";path.write_text(json.dumps(d))
    identity=H.source_identity(x,res,path)
    assert identity["capacity_bytes"]==a.capacity and identity["writer_count"]==2
    d["capacity"]+=4096;path.write_text(json.dumps(d))
    with pytest.raises(ValueError,match="source arena"):H.source_identity(x,res,path)


def test_late_growth_increases_headroom_and_reduces_trial():
    e=evidence()
    for i,stage in enumerate(H.STAGES):
        peak=(8,8,10,22)[i]*M
        e[stage].update(peak_observed_bytes=peak,minimum_observed_remaining_bytes=32*M-peak)
    p=H.plan(IDENT,e,attested=True)
    assert p["largest_checkpoint_peak_increase_bytes"]==12*M
    assert p["retained_headroom_bytes"]==12*M
    assert p["status"]=="no_reduction_candidate"
    assert p["nominal_capacity_reduction_bytes"]==0
    assert p["checkpoint_peak_increases"][-1]=={"stage":H.STAGES[-1],"peak_increase_bytes":12*M}


def test_graduated_trials_are_bounded_and_distinct():
    assert H.reduction_steps(4*M)==(4*M,2*M,M)
    assert H.reduction_steps(H.PAGE)==(H.PAGE,)
    assert H.reduction_steps(0)==()
    for d in H.TRIAL_DIVISORS:
        p=H.plan(IDENT,evidence(),attested=True,trial_divisor=d)
        assert p["nominal_capacity_reduction_bytes"]==4*M//d
        assert p["maximum_trial_reduction_bytes"]==4*M
        assert p["available_trial_reductions_bytes"]==[4*M,2*M,M]
        assert p["proposed_test_capacity_bytes"]>=p["peak_observed_bytes"]+p["retained_headroom_bytes"]
    for d in (0,3,True):
        with pytest.raises(ValueError):H.plan(IDENT,evidence(),attested=True,trial_divisor=d)

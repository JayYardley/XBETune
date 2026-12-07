import copy,uuid
import pytest
from xbetune import fmv_memory_comparison as M
from xbetune import companion_capture as C
from tests.test_companion_capture import scope

def run(variant="baseline",pre=1000,movie=600,post=950,jitter=0,frame=33333):
    s=scope(variant,"b" if variant=="baseline" else "d")
    rows=[];minimum=16384
    for seg,(stage,free) in enumerate((("gameplay",pre),("fmv",movie),("gameplay",post)),1):
        for i in range(12):
            v=free*4096;minimum=min(minimum,v)
            rows.append(dict(elapsed_ms=(len(rows)+1)*1000+jitter,stage=stage,segment=seg,
                sample=len(rows)+1,missing=0,physical_bytes=64*1024**2,free_bytes=v,
                minimum_free_bytes=minimum,frame_us=frame,kernel_build=5838))
    return dict(schema=C.SCHEMA,run_id=uuid.uuid4().hex,scope=s,end_state="finished",rows=rows)

def test_movie_relative_delta_and_repeat_gate():
    a=run();b=run("candidate",movie=800,jitter=1)
    r=M.compare([a],[b]);assert r["status"]=="repeat_required"
    w=r["pairs"][0]["windows"][0]
    assert w["delta"]["movie_minimum_bytes"]==200*4096
    assert w["delta"]["movie_dip_reduction_bytes"]==200*4096
    assert w["delta"]["post_minus_pre_improvement_bytes"]==0
    r=M.compare([a,run(jitter=2)],[b,run("candidate",movie=810,jitter=3)])
    assert r["status"]=="repeatable_sampled_headroom_improvement"
    assert not r["physical_memory_reclamation_verified"] and not r["patch_qualification_authorized"]

def test_different_baseline_and_regressions():
    a=run()
    assert M.compare([a],[run("candidate",pre=1200,movie=800,post=1150)])["status"]=="different_starting_headroom"
    assert M.compare([a],[run("candidate",movie=500)])["status"]=="possible_memory_regression"
    assert M.compare([a],[run("candidate",movie=800,post=800)])["status"]=="possible_memory_regression"
    assert M.compare([a],[run("candidate",movie=800,frame=40000)])["status"]=="possible_timing_regression"

def test_boundary_gap_and_missing_movie_not_comparable():
    a=run();b=run("candidate",movie=800)
    for r in b["rows"][12:]:r["elapsed_ms"]+=5000
    assert M.compare([a],[b])["status"]=="incomplete_or_unmatched_movie_windows"
    a=run();b=run("candidate",movie=800)
    a["rows"]=a["rows"][12:];b["rows"]=b["rows"][12:]
    assert M.compare([a],[b])["status"]=="incomplete_or_unmatched_movie_windows"

def test_duplicate_relabel_and_changed_configuration_refused():
    a=run();b=run("candidate",movie=800)
    c=copy.deepcopy(a);c["run_id"]=uuid.uuid4().hex
    with pytest.raises(C.CompanionError,match="Duplicate sample"):M.compare([a,c],[b])
    b["scope"]["ini_sha256"]="f"*64
    with pytest.raises(C.CompanionError,match="controls differ"):M.compare([a],[b])
    b=run("candidate",movie=800)
    for r in b["rows"]:r["physical_bytes"]=128*1024**2
    with pytest.raises(C.CompanionError,match="RAM or kernel"):M.compare([a],[b])

def test_debugger_research_contains_movie_comparison():
    from xbetune import companion_research as R
    p=R.plan(run(),run("candidate",movie=800))
    assert p["fmv_memory_comparison"]["status"]=="repeat_required"
    assert "Movie-relative memory comparison" in R.display(p)
    assert not p["patch_qualification_authorized"]

def test_finite_32bit_baseline_is_explicit(monkeypatch):
    from xbetune import fmv_resource_trace as F,fmv_format_trial as T,native_research as N
    from tests.test_fmv_resource_trace import raw,CREATE,VIEW,LOCK,COPY
    a=F.summarize(raw([CREATE,VIEW,LOCK,COPY]))
    assert a["compatible_32bit_copy_entries"]==1
    create=(1,CREATE[1],640,480,0x11,0,0,0)
    copy=(4,COPY[1],1280,480,10,0,0,0)
    b=F.summarize(raw([create,VIEW,LOCK,copy]))
    assert b["status"]=="selected_ordered_chain_observed" and b["compatible_32bit_copy_entries"]==0
    monkeypatch.setattr(N,"accepted",lambda s:[("xemu",{"kind":F.MODE,**b})])
    assert not T.baseline({})
    monkeypatch.setattr(N,"accepted",lambda s:[("xemu",{"kind":F.MODE,**a})])
    assert T.baseline({})
    a.pop("compatible_32bit_copy_entries")
    assert not T.baseline({})

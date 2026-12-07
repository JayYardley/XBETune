import copy
import pytest
from xbetune import companion_capture as C, companion_lifetime as L, companion_research as R

def cap():
    rows=[]
    for seg,stage,free in ((0,"gameplay",1000),(1,"fmv",300),(2,"gameplay",850)):
        for j in range(12):
            i=len(rows)
            rows.append(dict(elapsed_ms=i*1000,stage=stage,segment=seg,sample=i+1,missing=0,
                physical_bytes=64*1024**2,free_bytes=free*4096,
                minimum_free_bytes=min(free,300 if seg else 1000)*4096,
                frame_us=33333,kernel_build=5838))
    return C.validate(dict(schema=C.SCHEMA,run_id="a"*32,scope=dict(title_id=123,
        source_sha256="b"*64,candidate_sha256="c"*64,ini_sha256="d"*64,environment="original_xbox",
        ram_mb=64,cpu_mhz=733,scenario="mission",instrumentation="scope1",variant="baseline"),
        end_state="finished",rows=rows))

def event(seq,t,kind,aid,sid=0,size=0):
    return dict(sequence=seq,elapsed_ms=t,kind=kind,allocation_id=aid,site_id=sid,requested_bytes=size)

def trace(a):
    return dict(schema=L.SCHEMA,capture_sha256=L.binding(a),initial_empty=True,complete=True,
        dropped_events=0,sites=[dict(site_id=1,domain="movie_texture",label="texture"),
        dict(site_id=2,domain="movie_decoder",label="decoder")],events=[
        event(0,12000,"allocate",1,1,1024**2),event(1,13000,"allocate",2,1,512*1024),
        event(2,14000,"failed",0,2,256*1024),event(3,24000,"release",1),
        event(4,25000,"release",2)])

def test_scoped_lifetime_and_research():
    a=cap()
    x=L.analyze(a,trace(a))
    assert x["scope_consistent"]
    assert x["observed_peak_requested_bytes"]==1536*1024
    assert x["observed_live_requested_bytes"]==0
    assert x["sites"][0]["cross_stage_releases"]==2
    assert x["sites"][0]["fmv_peak_requested_bytes"]==1536*1024
    assert x["sites"][1]["failed"]==1
    p=R.plan(a,allocation_trace=trace(a))
    assert p["actions"][0]["key"]=="allocation_failure"
    assert {"movie_texture","movie_lifetime","memory_pressure","retained"} <= {q["key"] for q in p["actions"]}
    assert all(not q["auto_apply"] for q in p["actions"])
    assert not p["patch_qualification_authorized"] and not x["physical_memory_verified"]

@pytest.mark.parametrize("field,value",[("initial_empty",False),("complete",False),("dropped_events",1)])
def test_loss_invalidates_live_totals(field,value):
    a=cap();t=trace(a);t[field]=value
    x=L.analyze(a,t)
    assert not x["scope_consistent"] and x["observed_peak_requested_bytes"] is None
    assert R.plan(a,allocation_trace=t)["actions"][0]["key"]=="repeat_capture"

def test_sequence_gap_and_unmatched_release():
    a=cap();t=trace(a);t["events"].pop(1)
    x=L.analyze(a,t)
    assert set(x["faults"])=={"sequence_gap","unmatched_release"}

def test_reused_id_and_wrong_capture():
    a=cap();t=trace(a);t["events"][1]["allocation_id"]=1
    with pytest.raises(C.CompanionError):L.analyze(a,t)
    t=trace(a);t["capture_sha256"]="f"*64
    with pytest.raises(C.CompanionError):L.analyze(a,t)

def test_no_events_and_outside_scope():
    a=cap();t=trace(a);t["events"]=[]
    assert not L.analyze(a,t)["scope_consistent"]
    t=trace(a);t["events"][-1]["elapsed_ms"]=40000
    with pytest.raises(C.CompanionError):L.analyze(a,t)

def test_incomplete_capture_no_fake_measurements():
    a=cap();a["end_state"]="stale"
    p=R.plan(a)
    assert [q["key"] for q in p["actions"]]==["repeat_capture"]

def test_comparison_and_display(tmp_path):
    a=cap();b=copy.deepcopy(a);b["run_id"]="e"*32
    b["scope"]["candidate_sha256"]="f"*64;b["scope"]["variant"]="new"
    for r in b["rows"]:r["frame_us"]=40000
    p=tmp_path/"base.json";q=tmp_path/"candidate.json"
    C.save(p,a);C.save(q,b)
    report=R.open_report(p,q)
    assert "timing" in [r["key"] for r in report["actions"]]
    assert "XBETune | Companion" in R.display(report)
    assert "No patches applied or qualified" in R.display(report)

def test_missing_metrics_no_false_memory_lead():
    a=cap()
    for r in a["rows"]:r["free_bytes"]=None
    p=R.plan(a)
    assert [q["key"] for q in p["actions"]]==["repeat_capture"]

def test_open_allocation_trace_and_display(tmp_path):
    import json
    a=cap();p=tmp_path/"capture.json";q=tmp_path/"alloc.json"
    C.save(p,a)
    q.write_text(json.dumps(trace(a)))
    report=R.open_report(p,allocation_path=q)
    assert "Selected allocator observations" in R.display(report)
    assert "texture (movie_texture)" in R.display(report)
    assert not report["memory_reclamation_authorized"]


def test_boundary_ambiguity_never_assigns_fmv():
    a=cap()
    a["rows"][12]["elapsed_ms"]=11000
    t=trace(a)
    t["events"][0]["elapsed_ms"]=11000
    x=L.analyze(a,t)
    assert x["sites"][0]["fmv_peak_requested_bytes"]==512*1024

def test_release_at_last_fmv_sample_is_still_fmv():
    a=cap();t=trace(a)
    t["events"][3]["elapsed_ms"]=23000
    assert L.analyze(a,t)["sites"][0]["cross_stage_releases"]==1

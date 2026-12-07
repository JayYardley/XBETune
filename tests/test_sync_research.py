import copy
from types import SimpleNamespace
import pytest
from xbetune import sync_research as S, simulation_risk as R

SRC="a"*64
PATCH="b"*64

def sample(n,wait=80,frame=100,rejected=0,fault=0):
    return dict(schema="xbetune-stage-sample-v1",source_sha256=SRC,patched_sha256=PATCH,
        mode="frame_timing",fault_flags=fault,boundary_entries=1,presentation_entries=n+rejected+1,
        original_wait_returns=n,matched_intervals=n,rejected_intervals=rejected,
        last_presentation_interval_ticks=frame if n and not fault else None,
        last_original_wait_ticks=wait if n and not fault else None,
        clock_rate_verified=False,gpu_busy_time_verified=False,completed_frames_verified=False)

def run(rows):
    return S.profile(rows,source=SRC,patched=PATCH,same_run_attested=True)

def row(n,stage="gameplay",**kw):
    return {"stage":stage,"sample":sample(n,**kw)}

def test_single_classification_not_gpu_busy():
    assert S.single(sample(2))["classification"]=="selected_wait_dominant"
    assert S.single(sample(2,wait=20))["classification"]=="selected_wait_minor"
    assert S.single(sample(2,wait=50))["classification"]=="selected_wait_mixed"
    assert not S.single(sample(2))["gpu_busy_time_verified"]
    assert S.single(sample(0)) is None

def test_duplicate_poll_and_skipped_matches():
    r=run([row(1),row(1),row(4),row(5),row(6),row(7),row(8)])
    assert len(r["observations"])==5
    assert r["unobserved_matched_intervals"]==2
    assert r["segments"][0]["classification"]=="repeat_wait_dominance_lead"
    assert not r["patch_qualification_authorized"]

def test_transition_not_misattributed_and_rejections():
    r=run([row(1),row(2),row(4,"heavy_effects",rejected=1),row(5,"heavy_effects",rejected=1)])
    assert [v["stage"] for v in r["observations"]]==["gameplay","heavy_effects"]
    assert r["unobserved_matched_intervals"]==2 and r["rejected_intervals"]==1

def test_reset_fault_and_changed_duplicate():
    for last in (row(1),row(4,fault=1),row(3,wait=30)):
        r=run([row(2),row(3),last])
        assert r["faults"] and r["segments"][0]["classification"]=="invalidated"

def test_scope_identity_refused():
    x=row(2);x["sample"]["patched_sha256"]="c"*64
    with pytest.raises(ValueError):run([row(1),x])

def f(va,name,calls=()):
    return SimpleNamespace(va=va,name=name,calls=calls)

def test_mixed_domain_graph_and_unknown_never_render_only():
    res=SimpleNamespace(funcs={1:f(1,"main",[(10,2),(11,3)]),2:f(2,"D3DDevice_Present"),
        3:f(3,"updatephysics",[(30,4),(31,99)]),4:f(4,"MissionCountdown")})
    r=R.inventory(res)
    assert r["named_side_effect_leads"]=={"simulation":1,"mission_clock":1}
    assert r["unresolved_direct_edges"]==1
    assert not r["render_only_verified"] and not r["automatic_timing_edit_authorized"]
    res.funcs[3].name="unknown";res.funcs[4].name="unknown"
    assert R.inventory(res)["assessment"]=="insufficient_semantic_evidence"

def test_bounded_graph(monkeypatch):
    monkeypatch.setattr(R,"MAX_NODES",1)
    res=SimpleNamespace(funcs={1:f(1,"main",[(10,2)]),2:f(2,"D3DDevice_Present")})
    assert R.inventory(res)["truncated"]


def test_root_scan_is_bounded(monkeypatch):
    monkeypatch.setattr(R,"MAX_ROOT_SCAN_EDGES",1)
    res=SimpleNamespace(funcs={1:f(1,"main",[(10,2),(11,2)]),2:f(2,"unknown")})
    out=R.inventory(res)
    assert out["truncated"] and out["root_scan_edges"]==1
    assert not out["render_only_verified"]

def test_exported_profile_recomputed(tmp_path):
    import json
    path=tmp_path/"profile.json"
    data=dict(source_sha256=SRC,patched_sha256=PATCH,same_run_attested=True,
              rows=[row(1),row(2)])
    path.write_text(json.dumps(data))
    assert len(S.load_profile(path)["observations"])==1
    data["gpu_busy_time_verified"]=True
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):S.load_profile(path)
    path.write_text('{"rows":[],"rows":[]}')
    with pytest.raises(ValueError):S.load_profile(path)

def test_invalid_initialized_boundary_not_timing_evidence():
    s=sample(2);s["boundary_entries"]=0
    assert S.single(s) is None
    r=run([row(1),{"stage":"gameplay","sample":s}])
    assert r["faults"]==["invalid_device_boundary"]

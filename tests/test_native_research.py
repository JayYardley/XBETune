import copy
from xbetune import native_research as N
from xbetune.diagnostic_summary import summary

SRC="a"*64
CAND="b"*64

def result(kind="memory_timing_observation",**kw):
    return dict(original_game_sha256=SRC,source_sha256="c"*64,patched_sha256=CAND,
        kind=kind,environment="xemu",disc_readback_verified=True,live_hook_and_payload_verified=True,
        ram_profile_mib=64,sample_window_complete=True,sample_count=5,runtime_fault_observed=False,**kw)

def state(*rows):
    return dict(source_sha256=SRC,hardware={"ram_mb":64,"environment":"original_xbox"},
        native_continuation={"emulator_trials":[dict(candidate_sha256=r["patched_sha256"],kind=r["kind"],
            verified_observation=True,result=r) for r in rows]})

def memory():
    return result(memory_sample_valid=True,total_physical_pages=16000,available_pages=500,minimum_available_pages=200)

def test_memory_budget_and_summary_integration():
    s=state(memory())
    p=N.plan(s,nominal_hd_bytes=4*1024**2)
    assert p["actions"][0]["key"]=="memory_pressure"
    assert p["observations"][0]["metrics"]["nominal_hd_shortfall_bytes"]==4*1024**2-200*4096
    assert not p["memory_reclamation_authorized"]
    assert summary(s)["research_actions"][0]["key"]=="memory_pressure"

def test_identity_and_environment_gates():
    for k,v in (("original_game_sha256","d"*64),("patched_sha256","d"*64),
                ("environment","original_xbox"),("disc_readback_verified",False),
                ("live_hook_and_payload_verified",False),("ram_profile_mib",128)):
        s=state(memory())
        s["native_continuation"]["emulator_trials"][0]["result"][k]=v
        assert not N.plan(s)["observations"]
    s=state(memory())
    s["native_continuation"]["emulator_trials"][0]["verified_observation"]=False
    assert not N.plan(s)["observations"]

def test_unified_component_cannot_override_identity_or_fault():
    r=result("unified_observation",components=[
        {"kind":"memory_timing_observation","original_game_sha256":"d"*64},
        {"kind":"memory_timing_observation","memory_sample_valid":True,
         "total_physical_pages":16000,"available_pages":500,"minimum_available_pages":200,
         "sample_count":5,"sample_window_complete":True}])
    r["runtime_fault_observed"]=True
    p=N.plan(state(r))
    assert len(p["observations"])==1
    assert not p["observations"][0]["metrics"]
    assert p["actions"][0]["key"]=="probe_coverage"

def test_physical_snapshot_not_window_or_cross_boot_merge():
    s=state(memory())
    r=memory()
    r["environment"]="original_xbox";r["running_disk_identity_verified"]=True
    s["native_continuation"]["observations"]=[r]
    p=N.plan(s)
    assert len(p["observations"])==2
    assert p["observations"][1]["scope"]=="snapshot_or_partial"
    assert not p["observations"][1]["gameplay_coverage_verified"]
    assert "total_reclaimed_bytes" not in p

def test_arena_coverage_and_scope():
    a=result("arena_highwater_observation",capacity_bytes=8*1024**2,peak_observed_bytes=1024**2,
             writer_count=2,observed_writers=2,writer_observations=[1,3])
    assert N.plan(state(a))["actions"][0]["key"]=="arena"
    a["observed_writers"]=1;a["writer_observations"]=[1,0]
    assert N.plan(state(a))["actions"][0]["key"]=="probe_coverage"

def test_ledger_requested_not_physical():
    row=dict(events=4,allocation_returns=3,null_returns=1,release_returns=1,matched_releases=1,
        live_allocations=1,observed_current_requested_bytes=1024,
        observed_peak_requested_bytes=1024**2,fault_flags=0)
    r=result("allocation_lifetime_observation",allocation_lifetime_ledgers=[row])
    p=N.plan(state(r))
    assert p["actions"][0]["key"]=="allocation_failure"
    assert p["observations"][0]["metrics"]["selected_ledgers"][0]["requested_peak_bytes"]==1024**2
    row["live_allocations"]=3
    assert N.plan(state(r))["actions"][0]["key"]=="probe_coverage"

def test_surface_correlation_never_ownership_or_native_hd():
    r=result("surface_graph_observation",surface_graph_ambiguities=0,surface_graph_stable_samples=2,
        render_targets=[dict(role="color",dimensions=[640,480],format=6,pointer_correlation_observed=True)])
    p=N.plan(state(r))
    assert p["actions"][0]["key"]=="surface_graph" and not p["native_720p_verified"]
    r["surface_graph_ambiguities"]=1
    assert N.plan(state(r))["actions"][0]["key"]=="surface_unknown"

def test_imported_companion_capture_is_not_native_state():
    s=state(memory())
    s["native_continuation"]={"companion_capture":{"patch_qualification_authorized":True}}
    assert not N.plan(s)["actions"]

def test_invalid_fault_word_and_empty_arena_writers():
    r=memory()
    r["fault_flags"]=False
    assert N.plan(state(r))["actions"][0]["key"]=="probe_coverage"
    a=result("arena_highwater_observation",capacity_bytes=1024,peak_observed_bytes=512,
             writer_count=2,observed_writers=0,writer_observations=[0,0])
    assert N.plan(state(a))["actions"][0]["key"]=="probe_coverage"


def test_fmv_prefix_is_research_only_even_after_repeated_polls():
    from xbetune.fmv_resource_trace import summarize
    from tests.test_fmv_resource_trace import raw,CREATE,VIEW,LOCK,COPY
    v=summarize(raw([CREATE,VIEW,LOCK,COPY]))
    p=N.plan(state(result("unified_observation",components=[{**v,"kind":"fmv_resource_trace",
        "sample_window_complete":True,"sample_count":100}])))
    assert p["observations"][0]["scope"]=="snapshot_or_partial"
    assert p["actions"][0]["key"]=="fmv_resource_chain"
    assert not p["patch_qualification_authorized"]
    assert not p["memory_reclamation_authorized"]
    v["patch_eligible"]=True
    p=N.plan(state(result("unified_observation",components=[{**v,"kind":"fmv_resource_trace"}])))
    assert p["actions"][0]["key"]=="probe_coverage"

def test_fmv_prefix_only_useful_when_valid_and_executed():
    from xbetune.native_xemu import useful
    from xbetune.fmv_resource_trace import summarize,MODE
    from tests.test_fmv_resource_trace import raw,CREATE
    assert useful(summarize(raw([CREATE])),MODE)
    assert not useful(summarize(raw([])),MODE)
    assert not useful(summarize(raw([CREATE],fault=1)),MODE)

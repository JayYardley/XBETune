from xbetune.runtime_refinement import capacity_trial,observations

def test_conservative_capacity():
    assert capacity_trial(16*1024*1024,4*1024*1024)==14*1024*1024
    assert capacity_trial(4*1024*1024,3*1024*1024) is None
    assert capacity_trial(4*1024*1024,0) is None

def test_faulted_or_wrong_identity_evidence_rejected(monkeypatch):
    import xbetune.runtime_refinement as R
    class X:
        def sha256(self):return "a"*64
    s={"hardware":{"ram_mb":64}}
    v={"kind":"arena_highwater_observation","original_game_sha256":"a"*64,"environment":"xemu",
       "disc_readback_verified":True,"live_hook_and_payload_verified":True,"sample_window_complete":True,
       "runtime_fault_observed":False,"fault_flags":0,"sample_count":4,"ram_profile_mib":64}
    monkeypatch.setattr(R,"emulated_observations",lambda s:[v,{**v,"runtime_fault_observed":True},{**v,"original_game_sha256":"b"*64}])
    assert observations(X(),s,"arena_highwater_observation")==[v]

def test_combined_without_atomic_heap_rejected():
    from types import SimpleNamespace
    from xbetune.runtime_refinement import split_heap
    from xbetune.patch import PatchError
    import pytest
    with pytest.raises(PatchError,match="no heap group"):
        split_heap(None,None,SimpleNamespace(key="research-runtime-heap-display",recipes=()))
def test_working_arena_not_inferred_from_graphics_trial():
    from xbetune.runtime_refinement import has_working_arena
    s={"memory_preparation":{"optimization_trials":[{"outcome":"works","settings":["BackBufferCount"]}]}}
    assert not has_working_arena(s)
    s["memory_preparation"]["optimization_trials"].append({"outcome":"works","settings":["arena_capacity"]})
    assert has_working_arena(s)

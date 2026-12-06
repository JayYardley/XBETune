from types import SimpleNamespace
from xbetune.research_patch import weak_automatic_candidate
from xbetune.session_analysis import reuse_or_scan
from xbetune import native_continuation as N

def test_weak_candidate_is_not_automatic():
    row=SimpleNamespace(rationale="no linked graphics consumer and zero supporting presentation fields")
    c=SimpleNamespace(kind="generated",value=SimpleNamespace(recipes=[row]))
    assert weak_automatic_candidate(c)
    row.rationale="linked presentation"
    assert not weak_automatic_candidate(c)

def test_analysis_reuse_requires_exact_hash():
    x=SimpleNamespace(sha256=lambda:"a")
    y=SimpleNamespace(sha256=lambda:"b")
    res=SimpleNamespace(xbe=x);other=SimpleNamespace(xbe=y)
    cache={}
    assert reuse_or_scan(x,cache,lambda:res) is res
    assert reuse_or_scan(x,cache,lambda:None) is res
    assert reuse_or_scan(y,cache,lambda:other) is other

def test_native_capture_is_scoped(tmp_path,monkeypatch):
    import json
    from xbetune import auto_pipeline as A
    monkeypatch.setattr(A,"save",lambda *a:None)
    root=tmp_path/"xbetune-native-overlay-test";root.mkdir()
    name="native-selftest-allocations.xbe";(root/name).touch();(root/(name+".xbetune-native.json")).touch()
    row={"kind":"allocation_observation","file":name,"source_sha256":"b"*64,"patched_sha256":"c"*64}
    (root/"native-overlay-report.json").write_text(json.dumps({"source_sha256":"a"*64,"controls":[row]}))
    s={"phase":"prepare","source_sha256":"a"*64,"hardware":{"environment":"original_xbox","bios":"Cerbios debug"},"baseline_overlay_result":{"outcome":"not_qualified"},"last_native_overlay_diagnostic":{"directory":root.name},"history":[{"key":"baseline"}]}
    assert N.pending(tmp_path,s)["file"]==name
    result={"schema":"xbetune-native-overlay-observation-v1",**row,"running_disk_identity_verified":True,"live_hook_and_payload_verified":True,"observed_site_count":1}
    assert not N.record(tmp_path,s,{**result,"patched_sha256":"d"*64})
    assert N.record(tmp_path,s,result)
    assert N.pending(tmp_path,s) is None
    assert len(s["native_continuation"]["observations"])==1

def test_private_metrics_require_supported_imports():
    row={"kind":"private_live_panel","private_panel_rendered":True,"running_disk_identity_verified":True,"live_hook_and_payload_verified":True,"presentation_calls_per_second":30,"free_ram_mib":10,"minimum_free_ram_mib":7,"total_ram_mib":64}
    s={"hardware":{"ram_mb":64},"native_continuation":{"observations":[row]}}
    assert "free_ram_mib" not in N.baseline_metrics(s)
    row.update(clock_import_present=True,memory_imports_present=True)
    metrics=N.baseline_metrics(s)
    assert metrics["free_ram_mib"]==10 and metrics["presentation_calls_per_second"]==30
    assert metrics["reclaimed_bytes_verified"] is False
    row["minimum_free_ram_mib"]=11
    assert "free_ram_mib" not in N.baseline_metrics(s)

def test_headless_memory_budget_uses_pages_not_rounded_mebibytes():
    row={"kind":"memory_timing_observation","metrics_sampled":True,"memory_sample_valid":True,"running_disk_identity_verified":True,"live_hook_and_payload_verified":True,"memory_imports_present":True,"total_physical_pages":16200,"available_pages":1100,"minimum_available_pages":1001,"memory_samples":3}
    s={"hardware":{"ram_mb":64},"native_continuation":{"observations":[row]}}
    assert N.baseline_metrics(s)["minimum_available_bytes"]==1001*4096
    row["memory_sample_valid"]=False
    assert "minimum_available_bytes" not in N.baseline_metrics(s)

def test_emulator_result_not_physical_evidence(tmp_path,monkeypatch):
    from xbetune import auto_pipeline as A
    monkeypatch.setattr(A,"save",lambda *a:None)
    monkeypatch.setattr(N,"pending",lambda *a,**kw:None if kw.get("automatic") else {"patched_sha256":"a"*64,"source_sha256":"b"*64,"kind":"allocation_observation"})
    # This fixture represents an explicit retry; automatic selection has
    # already exhausted its candidates.
    s={"native_continuation":{"manual_retry":True}}
    N.record_emulation(tmp_path,s,{"patched_sha256":"a"*64,"source_sha256":"b"*64,"kind":"allocation_observation","environment":"xemu","disc_readback_verified":True,"live_hook_and_payload_verified":True,"useful":True,"status":"observed"})
    state=s["native_continuation"]
    assert state["completed"] and state["emulator_trials"][0]["verified_observation"]
    assert "manual_retry" not in state
    assert N.baseline_metrics(s)=={}

def test_automatic_emulator_result_uses_scheduled_candidate(tmp_path,monkeypatch):
    from xbetune import auto_pipeline as A
    monkeypatch.setattr(A,"save",lambda *a:None)
    row={"patched_sha256":"a"*64,"source_sha256":"b"*64,"kind":"allocation_observation"}
    def pending(folder,s,*,automatic=False):
        assert automatic
        return None if s.get("native_continuation",{}).get("emulator_trials") else row
    monkeypatch.setattr(N,"pending",pending)
    s={}
    N.record_emulation(tmp_path,s,{**row,"environment":"xemu","disc_readback_verified":True,"live_hook_and_payload_verified":True,"useful":True,"status":"observed"})
    assert s["native_continuation"]["completed"]
    assert s["native_continuation"]["emulator_trials"][0]["verified_observation"]
    assert N.baseline_metrics(s)=={}

def test_stale_emulator_result_does_not_consume_candidate(tmp_path,monkeypatch):
    from xbetune import auto_pipeline as A
    monkeypatch.setattr(A,"save",lambda *a:None)
    row={"patched_sha256":"a"*64,"source_sha256":"b"*64,"kind":"allocation_observation"}
    monkeypatch.setattr(N,"pending",lambda *a,**kw:row)
    s={}
    N.record_emulation(tmp_path,s,{**row,"patched_sha256":"c"*64,"environment":"xemu","disc_readback_verified":True,"live_hook_and_payload_verified":True,"useful":True,"status":"observed"})
    state=s["native_continuation"]
    assert state["emulator_paused"] and not state.get("completed")
    assert state["emulator_trials"]==[]
    assert N.baseline_metrics(s)=={}

def test_no_engineering_controls_in_normal_workflow(tmp_path):
    import json
    root=tmp_path/"xbetune-native-overlay-test";root.mkdir()
    (root/"native-overlay-report.json").write_text(json.dumps({"source_sha256":"a"*64,"controls":[{"kind":"loader_entry"},{"kind":"private_live_panel"}]}))
    s={"phase":"prepare","source_sha256":"a"*64,"hardware":{"environment":"original_xbox","bios":"Cerbios debug"},"baseline_overlay_result":{"outcome":"not_qualified"},"last_native_overlay_diagnostic":{"directory":root.name},"history":[{"key":"baseline"}]}
    assert N.pending(tmp_path,s) is None

def test_native_emulator_readiness_explains_missing_inputs(tmp_path):
    from xbetune.native_xemu import readiness
    from types import SimpleNamespace
    game=tmp_path/"game";game.mkdir()
    exe=tmp_path/"xemu.exe";exe.touch()
    pack=tmp_path/"xdvdfs.exe";pack.touch()
    firmware=SimpleNamespace(validated=lambda:"validated")
    assert "standalone XBE" in readiness(tmp_path/"default.xbe",exe,firmware,pack,None)[1]
    assert "Xemu is not installed" in readiness(game,None,firmware,pack,None)[1]
    assert "xdvdfs" in readiness(game,exe,firmware,None,None)[1]
    def bad():raise ValueError("Missing BIOS")
    assert "Missing BIOS" in readiness(game,exe,SimpleNamespace(validated=bad),pack,None)[1]
    inputs,reason=readiness(game,exe,firmware,pack,None)
    assert not reason and inputs==(str(game),exe,"validated",pack,None)

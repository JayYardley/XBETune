import json
from xbetune import native_continuation as N
from xbetune.native_xemu import sample_quality

def fixture(tmp_path):
    root=tmp_path/"xbetune-native-overlay-test";root.mkdir()
    rows=[]
    for i,kind in enumerate(("allocation_observation","display_mode_observation","scanout_observation"),1):
        name=f"native-selftest-{i}.xbe"
        (root/name).touch();(root/(name+".xbetune-native.json")).touch()
        rows.append({"kind":kind,"file":name,"source_sha256":"b"*64,"patched_sha256":str(i)*64})
    (root/"native-overlay-report.json").write_text(json.dumps({"source_sha256":"a"*64,"controls":rows}))
    s={"phase":"prepare","source_sha256":"a"*64,"hardware":{"environment":"original_xbox","bios":"Cerbios debug"},"baseline_overlay_result":{"outcome":"not_qualified"},"last_native_overlay_diagnostic":{"directory":root.name},"history":[{"key":"baseline"}]}
    return s,rows

def observed(row):
    return {**row,"status":"observed","environment":"xemu","disc_readback_verified":True,"live_hook_and_payload_verified":True,"useful":True,"sample_window_complete":True}

def test_partial_startup_does_not_finish_all_diagnostics(tmp_path,monkeypatch):
    monkeypatch.setattr("xbetune.auto_pipeline.save",lambda *a:None)
    s,rows=fixture(tmp_path)
    assert N.emulation_due(tmp_path,s)
    N.record_emulation(tmp_path,s,observed(rows[0]))
    assert not s["native_continuation"].get("completed")
    assert N.emulation_due(tmp_path,s) and N.pending(tmp_path,s)["kind"]=="display_mode_observation"
    N.record_emulation(tmp_path,s,{"status":"inconclusive"})
    assert N.emulation_due(tmp_path,s) and N.pending(tmp_path,s)["kind"]=="scanout_observation"
    N.record_emulation(tmp_path,s,observed(rows[2]))
    assert s["native_continuation"]["suite_status"]=="partial"
    assert not N.pending(tmp_path,s)
    assert len(N.emulated_observations(s))==2
    assert N.baseline_metrics(s)=={}

def test_unavailable_and_cancel_pause_without_consuming_probe(tmp_path,monkeypatch):
    monkeypatch.setattr("xbetune.auto_pipeline.save",lambda *a:None)
    s,rows=fixture(tmp_path)
    for status in ("unavailable","cancelled"):
        N.record_emulation(tmp_path,s,{"status":status})
        assert not N.emulation_due(tmp_path,s)
        assert not s["native_continuation"]["emulator_trials"]
        assert N.pending(tmp_path,s)["kind"]==rows[0]["kind"]

def test_legacy_revision151_session_can_repeat_suite():
    s={"native_continuation":{"completed":True,"emulator_attempted":True,"emulator_result":{"status":"observed"}}}
    assert N.refresh_legacy_suite(s)
    assert "completed" not in s["native_continuation"]
    assert s["native_continuation"]["legacy_emulator_result"]["status"]=="observed"

def test_later_display_evidence_preferred_over_first_two_allocations():
    a={"observed_site_count":2,"allocation_sites":[{"returns":1},{"returns":1}]}
    b={"observed_site_count":2,"display_mode_observations":[{"last_completed_request":{"mode":1}}]}
    assert sample_quality(b)>sample_quality(a)

def test_partial_suite_rebuild_keeps_original_results():
    old={"suite_status":"partial","completed":True,"emulator_trials":[{"verified_observation":True,"kind":"allocation_observation"}]}
    s={"native_continuation":old,"last_native_overlay_diagnostic":{"directory":"old"},"history":[{"key":"baseline"}]}
    assert N.refresh_partial_suite(s)
    assert s["previous_native_continuation"]["emulator_trials"]==old["emulator_trials"]
    assert "last_native_overlay_diagnostic" not in s
    assert not N.refresh_partial_suite(s)

def test_requested_probe_requires_its_own_evidence():
    from xbetune.native_xemu import useful
    assert not useful({"last_completed_request":{"mode":1}},"scanout_observation")
    assert not useful({"observed_site_count":2},"memory_timing_observation")
    assert useful({"memory_sample_valid":True},"memory_timing_observation")
    assert useful({"scanout_observed":True},"scanout_observation")

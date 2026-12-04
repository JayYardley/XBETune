from xbetune import failure_diagnosis as D,reports as R
from tests.test_auto_pipeline import HW

def report(probe=None,**extra):
    r=R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"plan_sha256":"c"*64,"stage":"display"},
        {"outcome":"black_screen","baseline":"yes","environment":"original_xbox"},HW)
    if probe:r["stage_probe"]=probe
    return {**r,**extra}

def test_observation_routing():
    assert D.classify(report(audio="yes"))["code"]=="audio_without_picture"
    assert D.classify(report({"mode":"counter","entered":0}))["code"]=="inconclusive"
    assert D.classify(report({"mode":"return","entered":1,"returned":0,"last_hresult":None}))["code"]=="entered_no_return_observed"
    assert D.classify(report({"mode":"return","entered":1,"returned":1,"last_hresult":0x80004005}))["code"]=="graphics_call_error"
    assert D.classify(report({"mode":"return","entered":1,"returned":1,"last_hresult":0}))["code"]=="graphics_call_returned"

def test_matched_allocation_and_invalid_counts():
    probe={"mode":"allocation","entered":3,"returned":2,"null_returns":1,"last_request_bytes":4096,"allocator_ordinal":165}
    r=report(probe);h={"key":"plan:"+"c"*64,"sha256":"b"*64,"report_id":r["report_id"],"outcome":"black_screen"}
    assert D.matched(r,h,"a"*64,HW)["memory_priority"]
    assert D.matched(r,{**h,"outcome":"freeze"},"a"*64,HW) is None
    assert D.matched(r,h,"f"*64,HW) is None
    for change in ({"returned":4},{"null_returns":3},{"allocator_ordinal":99}):
        s={"schema":"xbetune-stage-sample-v1","patched_sha256":"b"*64,**probe,**change}
        assert not R.add_probe_sample(report(),s)
    assert not D.classify(report({**probe,"allocator_ordinal":15}))["memory_priority"]

def test_surface_observation_scoped_routing():
    sample={"schema":"xbetune-stage-sample-v1","source_sha256":"a"*64,
            "patched_sha256":"b"*64,"mode":"surface_observation","surface_kind":"creation",
            "observed_requests":3,"argument_changes":1,"coverage_incomplete":False,
            "actual_render_target_verified":False,"last_requested_dimensions":[640,480],
            "last_requested_format":6,"pointer":123456}
    r=report()
    assert R.add_probe_sample(r,sample)
    assert "pointer" not in r["stage_probe"]
    assert D.classify(r)["code"]=="surface_creation_observed"
    assert not D.classify(r)["memory_priority"]
    assert D.classify(report({**sample,"coverage_incomplete":True}))["code"]=="inconclusive"
    assert not R.add_probe_sample(report(),{**sample,"source_sha256":"f"*64})
    assert not R.add_probe_sample(report(),{**sample,"actual_render_target_verified":True})

def test_refinement_rejects_unmatched_configuration_revision():
    r=report({"mode":"return","entered":1,"returned":1,"last_hresult":0})
    h={"key":"plan:"+"c"*64,"sha256":"b"*64,"report_id":r["report_id"],"outcome":"black_screen"}
    identity={"ini_sha256":"d"*64,"ini_name":"xbetune.ini","relative_xbe_sha256":"e"*64}
    r["configuration_identity"]=identity
    assert D.matched(r,h,"a"*64,HW) is None
    assert D.matched(r,{**h,"configuration_identity":identity},"a"*64,HW)["code"]=="graphics_call_returned"
    assert D.matched(r,{**h,"configuration_identity":{**identity,"ini_sha256":"f"*64}},"a"*64,HW) is None

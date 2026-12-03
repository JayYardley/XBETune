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

from xbetune import failure_diagnosis as D,reports as R
from tests.test_auto_pipeline import HW

def fixture():
    original="a"*64;parent="b"*64;instrumented="d"*64;plan="c"*64;sid="f"*32
    obs={"outcome":"black_screen","baseline":"yes","environment":"original_xbox"}
    p=R.manifest_report({"source_sha256":original,"patched_sha256":parent,"plan_sha256":plan,"stage":"display"},obs,HW)
    h={"report_id":p["report_id"],"key":"plan:"+plan,"sha256":parent,"outcome":"black_screen"}
    r=R.manifest_report({"source_sha256":original,"patched_sha256":instrumented,"stage":"diagnostic-retest"},obs,HW)
    r.update(diagnostic_parent_sha256=parent,diagnostic_parent_plan_sha256=plan,diagnostic_parent_report_id=p["report_id"],diagnostic_mode="allocation")
    r["report_id"]=R.sha256((sid+":diagnostic:"+parent).encode()).hexdigest()[:32]
    r["stage_probe"]={"mode":"allocation","entered":2,"returned":2,"null_returns":1,"last_request_bytes":4096,"allocator_ordinal":165}
    s={"id":sid,"source_sha256":original,"hardware":HW,"reports":[p["report_id"],r["report_id"]],
       "diagnostic_links":{parent:{"report_id":r["report_id"],"diagnostic_sha256":instrumented,"parent_report_id":p["report_id"]}}}
    return r,h,p,s

def test_exact_retest_hint():
    r,h,p,s=fixture()
    assert D.matched_retest(r,h,p,s)["memory_priority"]
    assert R.evidence_score([r],s["source_sha256"],HW,plan=h["key"][5:])==(0,0)
    for updates in ({"issue":1},{"outcome":"works"},{"outcome":"freeze"},{"diagnostic_parent_report_id":"0"*32},{"diagnostic_parent_plan_sha256":"0"*64},{"patched_sha256":h["sha256"]},{"diagnostic_mode":"return"},{"hardware":{**HW,"ram_mb":128}}):
        assert D.matched_retest({**r,**updates},h,p,s) is None
    assert D.matched_retest(r,h,p,{**s,"diagnostic_links":{}}) is None
    assert D.matched_retest(r,h,p,{**s,"reports":[]}) is None
    assert D.matched_retest(r,h,None,s) is None

def test_retest_without_probe_not_a_hint():
    r,h,p,s=fixture();r.pop("stage_probe")
    assert D.matched_retest(r,h,p,s) is None


def test_session_diagnosis_validates_local_identity_and_prefers_direct_measurements():
    r,h,p,s=fixture()
    s["history"]=[h]
    assert D.session_diagnosis(s,[p,r])["memory_priority"]
    assert D.session_diagnosis(s,[{**p,"issue":1},r]) is None
    assert D.session_diagnosis({**s,"reports":[r["report_id"]]},[p,r]) is None
    assert D.session_diagnosis({**s,"diagnostic_links":{}},[p,r])["code"]=="inconclusive"
    direct={**p,"stage_probe":{"mode":"return","entered":1,"returned":1,"last_hresult":0x80004005}}
    assert D.session_diagnosis(s,[direct,r])["code"]=="graphics_call_error"
    assert D.session_diagnosis(s,[{**p,"audio":"yes"},r])["memory_priority"]
    assert D.session_diagnosis(s,[{**p,"audio":"yes"}])["code"]=="audio_without_picture"


def test_pressure_retest_routes_by_measured_page_counts():
    r,h,p,s=fixture()
    r["diagnostic_mode"]="allocation_pressure"
    probe={"mode":"allocation_pressure","allocator_ordinal":165,"failure_observed":True,
           "requested_bytes":6*1024*1024,"statistics_status":0,"total_pages":16384,
           "available_pages":1024,"cache_pages":0,"pool_pages":0,"stack_pages":0,"image_pages":0,
           "classification":"post_failure_aggregate_shortfall"}
    r["stage_probe"]=probe
    assert D.matched_retest(r,h,p,s)["memory_priority"]
    s["history"]=[h]
    assert D.session_diagnosis(s,[p,r])["code"]=="post_failure_shortfall"
    r["stage_probe"]={**probe,"available_pages":2048,"classification":"aggregate_sufficient_cause_unknown"}
    assert D.session_diagnosis(s,[p,r])["code"]=="contiguous_constraints_unknown"
    r["stage_probe"]={**probe,"available_pages":2048}
    assert D.matched_retest(r,h,p,s) is None
    r["stage_probe"]={**probe,"failure_observed":False}
    assert D.matched_retest(r,h,p,s) is None

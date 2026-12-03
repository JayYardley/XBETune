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

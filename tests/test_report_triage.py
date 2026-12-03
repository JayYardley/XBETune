from xbetune import report_triage as T,reports as R
from tests.test_auto_pipeline import HW

def sample(outcome="black_screen",**kwargs):
    r=R.manifest_report({"source_sha256":"a"*64,"patched_sha256":"b"*64,"plan_sha256":"c"*64,"stage":"display"},
        {"outcome":outcome,"baseline":"yes","environment":"original_xbox"},HW)
    return {**r,**kwargs}

def test_grouping_conflicts_and_privacy():
    a=sample();b=sample("works")
    result=T.build([a,{**a,"issue":7},b])
    assert result["unique_reports"]==2
    g=result["investigations"][0]
    assert g["status"]=="conflicting_outcomes" and g["report_count"]==2 and g["issues"]==[7]
    assert T.build([a,{**a,"outcome":"freeze"}])["conflicting_report_ids"]==[a["report_id"]]
    assert T.build([a,{**a,"outcome":"freeze"}])["unique_reports"]==0
    assert "C:/private" not in T.dumps([{**a,"notes":"C:/private"}])
    assert T.build([a,b])==T.build([b,a])

def test_incomplete_hardware_never_groups():
    a=sample();b=sample()
    for r in (a,b):r["hardware"]["ram_mb"]=None
    assert len(T.build([a,b])["investigations"])==2

def test_diagnostics_separate():
    a=sample()
    d=sample(stage="diagnostic-retest",patched_sha256="d"*64,plan_sha256="",diagnostic_parent_sha256=a["patched_sha256"],
       diagnostic_parent_plan_sha256=a["plan_sha256"],diagnostic_parent_report_id=a["report_id"])
    result=T.build([a,d])
    assert result["investigations"][0]["report_count"]==1
    assert result["diagnostic_links"][0]["reproduced_outcome"]
    d["hardware"]["ram_mb"]=128
    assert T.build([a,d])["diagnostic_links"][0]["status"]=="unlinked_or_incomplete"

def test_recognition_gap():
    r=sample("no_patch",stage="recognition",patched_sha256="a"*64)
    assert T.build([r])["investigations"][0]["status"]=="recognition_gap"

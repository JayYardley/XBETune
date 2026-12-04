from copy import deepcopy
from xbetune import combined_pacing as C,reports as R,auto_pipeline as A
from tests.test_auto_pipeline import HW

def session():
    return {"phase":"complete","current":None,"hardware_confirmed":True,"hardware":dict(HW),
            "history":[{"key":"baseline","outcome":"works"},{"key":"plan:"+"a"*64,"outcome":"works","stage":"display"}],"reports":[]}

def test_combined_gate():
    s=session()
    assert C.eligible(s)
    for k,v in (("phase","test"),("hardware_confirmed",False),("current",{}),("reports",["a"]*20)):
        assert not C.eligible({**s,k:v})
    s2=deepcopy(s);s2["hardware"]["environment"]="xemu"
    assert not C.eligible(s2)
    s2=deepcopy(s);s2["history"].append({"key":"plan:"+"b"*64,"outcome":"freeze","stage":C.STAGE})
    assert not C.eligible(s2)
    s2=deepcopy(s);s2["history"]+= [{"key":"plan:"+str(i),"outcome":"freeze"} for i in range(A.MAX_TESTS-1)]
    assert not C.eligible(s2)

def test_pacing_lineage_is_sanitized():
    d={"parent_sha256":"a"*64,"parent_plan_sha256":"b"*64,"baseline_diagnostic_sha256":"c"*64,"modified_diagnostic_sha256":"d"*64,
       "parent_report_id":"e"*32,"simulation_rate":"within_tolerance","game_speed":"same","audio":"same","physics":"same"}
    assert R.clean_combined_pacing({**d,"path":"private"})==d
    assert R.clean_combined_pacing({**d,"physics":"unknown"}) is None
    assert R.clean_combined_pacing({**d,"modified_diagnostic_sha256":"c"*64}) is None

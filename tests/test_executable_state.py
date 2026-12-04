import json
import pytest
from xbetune import executable_state as E,auto_pipeline as A
from tests.test_auto_pipeline import HW

def test_separate_records_even_for_identical_bytes(tmp_path):
    s={"id":"session","hardware":HW};digest="a"*64
    rows=[{"path":p,"sha256":digest,"valid":True,"references":[]} for p in ("default.xbe","demos/default.xbe")]
    E.inventory(tmp_path,s,rows)
    a,b=[E.open_target(tmp_path,s,e,digest) for e in rows]
    assert a["target_id"]!=b["target_id"]
    assert a["ini_section"]!=b["ini_section"]
    a["analysis"]={"engine":"one"};E.save(tmp_path,a)
    b["analysis"]={"engine":"two"};E.save(tmp_path,b)
    assert E.open_target(tmp_path,s,rows[0],digest)["analysis"]=={"engine":"one"}
    assert E.open_target(tmp_path,s,rows[1],digest)["analysis"]=={"engine":"two"}
    with pytest.raises(A.PipelineError,match="inventory changed"):E.inventory(tmp_path,s,[rows[0],{**rows[1],"sha256":"c"*64}])

def test_combined_observation_never_individual_pass(tmp_path):
    s={"id":"session","hardware":HW,"current":{"sha256":"b"*64}}
    rows=[]
    for path in ("default.xbe","engine.xbe"):
        e={"path":path,"valid":True,"references":[]}
        r=E.open_target(tmp_path,s,e,"a"*64)
        E.note_candidate(tmp_path,r,{"source_sha256":"a"*64,"patched_sha256":"c"*64,"stage":"display"},"plan:fixture")
        assert r["candidate_configurations"]["c"*64]["section"]==r["ini_section"]
        rows.append({"path":path,"target_id":r["target_id"],"source_sha256":"a"*64,"patched_sha256":"c"*64,"status":"patched"})
    manifest={"members":rows}
    report={"report_id":"d"*32,"outcome":"works"}
    E.observe(tmp_path,s,manifest,report);E.observe(tmp_path,s,manifest,report)
    for row in rows:
        r=json.loads(E.file(tmp_path,row["target_id"]).read_text())
        assert len(r["observations"])==1
        o=r["observations"][0]
        assert o["scope"]=="combined_game_observation" and o["individual_compatibility"]=="unverified" and not o["execution_confirmed"]

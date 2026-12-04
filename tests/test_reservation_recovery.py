from xbetune import reservation_retest as T, reports as R,allocation_reorder as O,reservation_probe as P,report_triage
from tests.test_auto_pipeline import HW
from tests.test_reservation_probe import sample

def fixture():
    source="a"*64;patched="b"*64;plan="c"*64;sid="d"*32
    m={"source_sha256":source,"patched_sha256":patched,"plan_sha256":plan,"stage":O.STAGE}
    r=R.manifest_report(m,{"outcome":"freeze","baseline":"yes","environment":"original_xbox"},HW)
    h={"stage":O.STAGE,"key":"plan:"+plan,"sha256":patched,"outcome":"freeze","report_id":r["report_id"]}
    s={"id":sid,"source_sha256":source,"hardware":HW,"hardware_confirmed":True,"phase":"exhausted","current":None,
       "history":[{"key":"baseline","sha256":source,"outcome":"works"},{"key":"plan:"+"e"*64,"outcome":"freeze"},h],"reports":[r["report_id"]]}
    d=R.manifest_report({"source_sha256":source,"patched_sha256":"f"*64,"stage":T.STAGE},{"outcome":"freeze","baseline":"yes","environment":"original_xbox"},HW)
    d.update(report_id=R.sha256((sid+":reservation:"+patched).encode()).hexdigest()[:32],diagnostic_mode=P.MODE,
        diagnostic_parent_sha256=patched,diagnostic_parent_plan_sha256=plan,diagnostic_parent_report_id=r["report_id"],
        stage_probe=sample(entered=1,early_success=1,reserved_a_null=1,completed_reserved=1))
    s["reports"].append(d["report_id"])
    return s,r,d

def test_recovery_requires_local_single_shifted_failure():
    s,r,d=fixture()
    assert T.linked_shifted_failure(s,[r,d])==d
    assert T.linked_shifted_failure(s,[r,{**d,"issue":1}]) is None
    assert T.linked_shifted_failure(s,[r,{**d,"outcome":"works"}]) is None
    assert T.linked_shifted_failure(s,[r,{**d,"diagnostic_parent_sha256":"e"*64}]) is None
    assert T.linked_shifted_failure(s,[r,{**d,"stage_probe":sample(entered=1,early_success=1)}]) is None
    assert T.linked_shifted_failure(s,[r,{**d,"hardware":{**HW,"ram_mb":128}}]) is None
    ev=T.recovery_evidence(s,d)
    assert R.clean_reservation_recovery({**ev,"pointer":123})==ev
    assert R.clean_reservation_recovery({**ev,"measured_sha256":ev["ordering_sha256"]}) is None

def test_diagnostic_not_compatibility_evidence():
    s,r,d=fixture()
    d={**d,"outcome":"works","plan_sha256":r["plan_sha256"]}
    assert R.evidence_score([r,d],r["source_sha256"],HW,plan=r["plan_sha256"])==(0,1)
    triage=report_triage.build([r,d])
    assert len(triage["investigations"])==1 and len(triage["diagnostic_links"])==1

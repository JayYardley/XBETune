from xbetune import qualification as Q

def state():
    return {"phase":"prepare","current":None,"history":[{"sha256":"a"*64,"report_id":"b"*32,"outcome":"works"}],"overlay_preference":"advanced"}

def test_clean_result_required_and_continuation(tmp_path):
    s=state();c={"key":"plan:example","sha256":"a"*64}
    r={"patched_sha256":c["sha256"],"report_id":"b"*32,"outcome":"black_screen"}
    assert not Q.queue(s,c,r)
    r["outcome"]="works"
    assert Q.queue(s,c,r) and Q.waiting(s)
    assert s["current"]==c and s["phase"]=="test"
    assert not Q.queue(s,c,r)
    Q.finish(tmp_path,s,"diagnostic failure")
    assert s["phase"]=="prepare" and s["current"] is None
    assert s["history"][0]["outcome"]=="works"

def test_delivery_does_not_claim_launch():
    c={"sha256":"a"*64}
    assert Q.delivery_evidence(c,{"environment":"original_xbox"})=="manual_unverified"
    c["deployment"]={"patched_sha256":"b"*64,"files_verified":2}
    assert Q.delivery_evidence(c,{"environment":"original_xbox"})=="manual_unverified"
    c["deployment"]["patched_sha256"]=c["sha256"]
    assert Q.delivery_evidence(c,{"environment":"original_xbox"})=="ftp_readback"

def test_multi_or_unrequested_diagnostics_not_queued():
    s=state();r={"patched_sha256":"a"*64,"report_id":"b"*32,"outcome":"works"}
    assert not Q.queue(s,{"key":"multi:x","sha256":"a"*64},r)
    s["overlay_preference"]="none"
    assert not Q.queue(s,{"key":"plan:x","sha256":"a"*64},r)

def test_pending_overlay_cannot_be_reported_or_transferred(tmp_path):
    from xbetune import auto_pipeline as A,xbox_deploy as D
    import pytest
    s=state();c={"key":"plan:x","sha256":"a"*64}
    assert Q.queue(s,c,{"patched_sha256":c["sha256"],"report_id":"b"*32,"outcome":"works"})
    s["overlay_parent"]=s["current"];s["current"]={"key":"overlay:"+"c"*64,"sha256":"c"*64}
    assert Q.waiting(s)
    s["hardware"]={"environment":"original_xbox","ram_mb":64,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"stock","region":"NTSC"}
    s["hardware_confirmed"]=True
    with pytest.raises(A.PipelineError,match="preparation"):A.report(tmp_path,s,tmp_path/"reports","works")
    with pytest.raises(D.DeploymentError,match="preparation"):D.deploy_current(tmp_path,s,"192.168.1.2","x","x","F")
    s["qualification_ready"]=s["current"]["sha256"]
    assert not Q.waiting(s)

def test_control_metadata_is_bounded():
    v={"parent_sha256":"a"*64,"overlay_sha256":"b"*64,"kind":"hook","index":2}
    assert Q.clean_control({**v,"address":1234})==v
    assert Q.clean_control({**v,"index":17}) is None

from tests.test_auto_pipeline import source,known_fixture,HW
def test_real_report_queues_only_after_clean_success(tmp_path,source,monkeypatch):
    from xbetune import auto_pipeline as A
    known_fixture(source,monkeypatch)
    folder,s=A.create(tmp_path/"sessions",source,HW)
    reports=tmp_path/"reports"
    A.report(folder,s,reports,"works")
    s["overlay_preference"]="advanced"
    s,_=A.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert not Q.waiting(s)
    clean=s["current"]["sha256"]
    r=A.report(folder,s,reports,"works")
    assert Q.waiting(s) and s["current"]["sha256"]==clean and r["patched_sha256"]==clean
    assert r["video_displayed"] is True and r["development_revision"]>=108
    Q.finish(folder,s,"test")
    assert s["phase"]=="prepare" and len(s["history"])==2

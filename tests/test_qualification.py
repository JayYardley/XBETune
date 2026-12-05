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

from xbetune import standalone_qualification as S,qualification as Q
from tests.test_standalone_qualification import fixture

def test_resume_promotes_complete_candidate_and_success_needs_no_controls(tmp_path):
    fixture(tmp_path)
    info=S.resume(tmp_path)
    assert info["status"]=="overlay_ready" and info["next_file"]==S.FINAL
    assert all(r["outcome"]=="pending" for r in info["controls"])
    info=S.record_final(tmp_path,"visible")
    assert info["status"]=="overlay_tested" and info["final_outcome"]=="visible"
    assert all(r["outcome"]=="pending" for r in info["controls"])

def test_failed_complete_candidate_enters_isolation_without_repeating_final(tmp_path):
    fixture(tmp_path);S.resume(tmp_path)
    info=S.record_final(tmp_path,"failed")
    assert info["next_file"]==S.PARENT_NAME and info["status"]=="awaiting_control"
    assert S.resume(tmp_path)["next_file"]==S.PARENT_NAME
    for _ in range(3):info=S.record(tmp_path,"works")
    assert info["status"]=="overlay_tested" and info["final_outcome"]=="failed"
    assert info["isolation_result"]=="storage_and_individual_hooks_booted"

def test_missing_overlay_is_not_loader_failure(tmp_path):
    fixture(tmp_path);S.resume(tmp_path)
    info=S.record_final(tmp_path,"missing")
    assert info["status"]=="overlay_tested" and info["visibility_user_reported"]=="missing"
    assert all(r["outcome"]=="pending" for r in info["controls"])

def test_prior_control_failure_not_promoted(tmp_path):
    fixture(tmp_path);S.record(tmp_path,"failed")
    assert S.resume(tmp_path)["status"]=="control_failed"
    assert not (tmp_path/S.FINAL).exists()

def test_main_prepare_complete_candidate_first(tmp_path,monkeypatch):
    from xbetune import auto_pipeline as A
    sha="c"*64
    s={"phase":"test","current":{"sha256":sha,"key":"overlay:"+sha},
       "overlay_parent":{"sha256":"a"*64},
       "qualification_return":{"sha256":"a"*64,"report_id":"b"*32},
       "history":[{"sha256":"a"*64,"report_id":"b"*32,"outcome":"works"}]}
    monkeypatch.setattr(A,"current_manifest",lambda *args:(tmp_path/"default.xbe",{"patched_sha256":sha}))
    monkeypatch.setattr(A,"save",lambda *args:None)
    def unexpected(*args):raise AssertionError("unnecessary controls")
    monkeypatch.setattr(Q,"controls",unexpected)
    Q.prepare(tmp_path,s)
    assert s["qualification_return"]["test_policy"]=="overlay_first" and not Q.waiting(s)

def test_main_migration_preserves_failure_isolation(tmp_path,monkeypatch):
    from xbetune import auto_pipeline as A
    c={"key":"overlay-storage:a","sha256":"a"*64}
    p={"key":"overlay:b","sha256":"b"*64}
    s={"current":c,"qualification_overlay":p,"qualification_return":{"isolation_started":True}}
    assert not Q.promote_pending(tmp_path,s)
    s["qualification_return"]={}
    assert not Q.promote_pending(tmp_path,s)
    s["qualification_return"]={"scope":"original"}
    monkeypatch.setattr(A,"current_manifest",lambda *args:None)
    monkeypatch.setattr(A,"save",lambda *args:None)
    assert Q.promote_pending(tmp_path,s) and s["current"]==p

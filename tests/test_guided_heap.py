import json
import pytest
from xbetune import guided_heap as G
from tests.test_paired_pages import PAIR,captures

def test_session_full_and_saved(tmp_path):
    s=G.Session(PAIR)
    while s.current:
        i,role=s.current
        s.record("works",captures()[i,role])
    assert s.result()["status"]=="partial_observed_recovery"
    path=tmp_path/"session.json";s.save(path)
    saved=json.loads(path.read_text())
    assert saved["complete"] and len(saved["captures"])==16
    assert saved["position"]==16

def test_failure_and_invalid_capture():
    s=G.Session(PAIR)
    with pytest.raises(ValueError):s.record("works")
    with pytest.raises(ValueError):s.record("works",captures()[0,"reduced"])
    assert s.position==0
    s.record("freeze")
    assert s.current==(0,"reduced")
    assert s.result()["status"]=="compatibility_failure"
    s.record("unknown")
    assert s.current==(1,"reduced")

def test_stale_capture_does_not_advance():
    s=G.Session(PAIR)
    s.record("works",captures()[0,"original"])
    with pytest.raises(ValueError):s.record("works",captures()[0,"original"])
    assert s.current==(1,"original")


def test_restore_and_safe_resume(tmp_path):
    s=G.Session(PAIR)
    for _ in range(6):
        i,role=s.current
        s.record("works",captures()[i,role])
    path=tmp_path/"prior.json";s.save_new(path)
    original=path.read_bytes()
    restored=G.Session.restore(PAIR,path)
    assert restored.position==6 and restored.snapshot()==s.snapshot()
    resumed=restored.restart_interrupted_run()
    assert resumed.position==4 and resumed.current==(0,"reduced")
    assert len(resumed.captures)==4 and len(restored.captures)==6
    new=tmp_path/"resumed.json";resumed.save_new(new)
    assert path.read_bytes()==original
    assert G.Session.restore(PAIR,new).position==4
    with pytest.raises(FileExistsError):resumed.save_new(new)

def test_restore_failure_and_completed_session(tmp_path):
    s=G.Session(PAIR);s.record("freeze")
    path=tmp_path/"failed.json";s.save_new(path)
    r=G.Session.restore(PAIR,path)
    assert r.position==4 and r.result()["status"]=="compatibility_failure"
    assert r.restart_interrupted_run().snapshot()==r.snapshot()
    while r.current:r.record("unknown")
    r.save(path)
    assert G.Session.restore(PAIR,path).current is None

@pytest.mark.parametrize("kind",["position","verdict","duplicate","wrong_build"])
def test_restore_refuses_tampering(tmp_path,kind):
    s=G.Session(PAIR);s.record("works",captures()[0,"original"])
    data=s.snapshot()
    if kind=="position":data["position"]=2
    elif kind=="verdict":data["comparison"]["status"]="review_hd_experiment"
    elif kind=="duplicate":data["captures"].append(data["captures"][0])
    else:data["captures"][0]["sample"]["patched_sha256"]="f"*64
    path=tmp_path/"bad.json";path.write_text(json.dumps(data))
    with pytest.raises(ValueError):G.Session.restore(PAIR,path)

def test_failed_save_does_not_advance(tmp_path,monkeypatch):
    s=G.Session(PAIR);path=tmp_path/"session.json";s.save_new(path)
    before=path.read_bytes()
    def fail(*args):raise OSError("disk failure")
    monkeypatch.setattr(s,"save",fail)
    with pytest.raises(OSError):s.record_saved(path,"works",captures()[0,"original"])
    assert s.position==0 and not s.captures and path.read_bytes()==before


def test_explicit_skip_and_legacy_ambiguity(tmp_path):
    s=G.Session(PAIR);s.record("unknown")
    p=tmp_path/"skip.json";s.save_new(p)
    assert G.Session.restore(PAIR,p).position==1
    data=s.snapshot();data["schema"]="xbetune-guided-heap-session-v1";data.pop("decisions")
    p.write_text(json.dumps(data))
    with pytest.raises(ValueError,match="ambiguous"):G.Session.restore(PAIR,p)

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

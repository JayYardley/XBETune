import json
import pytest
from xbetune import auto_pipeline as A,session_log as L
from tests.test_auto_pipeline import source,known_fixture,HW

def test_session_log_retains_each_test_and_resumes(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    folder,s=A.create(tmp_path/"sessions",source,HW)
    reports=tmp_path/"reports";kb=str(tmp_path/"kb.json")
    A.report(folder,s,reports,"works")
    s,_=A.advance(folder,A.load(folder),reports,kb)
    first=s["current"]["sha256"]
    A.report(folder,s,reports,"black_screen",audio="yes")
    s,_=A.advance(folder,A.load(folder),reports,kb)
    second=s["current"]["sha256"]
    A.report(folder,s,reports,"works")
    s=A.load(folder)
    dest=tmp_path/"session.json"
    data=L.export(folder,s,reports,dest)
    assert json.loads(dest.read_text())==data
    assert [v["outcome"] for v in data["history"]]==["works","black_screen","works"]
    assert [v["patched_sha256"] for v in data["reports"]][1:]==[first,second]
    assert {v["manifest"]["patched_sha256"] for v in data["prepared_attempts"]}=={first,second}
    assert sum(v["event"]=="candidate_attempt" for v in data["timeline"])==2
    assert not data["log_warnings"]
    assert str(source) not in dest.read_text()
    L.export(folder,s,reports,dest)

def test_candidate_failure_log_survives_no_output(tmp_path):
    L.append(tmp_path,"candidate_rejected",reason="Could not allocate workspace",candidate={"key":"plan:example"})
    L.append(tmp_path,"operation_finished",operation="advance",result="failed")
    events,issues=L.timeline(tmp_path)
    assert not issues and [v["event"] for v in events]==["candidate_rejected","operation_finished"]

def test_old_session_export_and_protected_destination(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    folder,s=A.create(tmp_path/"sessions",source,HW)
    (folder/L.EVENTS).unlink()
    data=L.collect(folder,s,tmp_path/"reports")
    assert data["log_warnings"]
    with pytest.raises(ValueError):L.export(folder,s,tmp_path/"reports",folder/"session.json")
    assert A.load(folder)["id"]==s["id"]

def test_redacts_common_sensitive_fields(tmp_path):
    L.append(tmp_path,"error",message=r"FTP failed 192.168.1.20 password=hunter2 C:\Users\private\game.xbe",password="never",verification_host="192.168.1.20")
    raw=(tmp_path/L.EVENTS).read_text()
    assert all(v not in raw for v in ("hunter2","private","192.168.1.20","never"))


def test_inventory_paths_local_only_and_export_redacted(tmp_path,source):
    folder,s=A.create(tmp_path/"sessions",source,HW)
    details=[r"default.xbe — possible launch targets: D:\\levels\\extra.xbe",r"Not found: default.xbe -> C:\\Users\\private\\debug.xbe", "password=secret-value"]
    assert L.append(folder,"workflow_inventory",details=details)
    events,_=L.timeline(folder)
    local=events[-1]["details"]
    assert local[0]==details[0] and local[1]==details[1]
    assert "secret-value" not in local[2]
    exported=L.collect(folder,s,tmp_path/"reports")["timeline"][-1]["details"]
    assert "[local path]" in exported[0] and "private" not in exported[1]
    assert "secret-value" not in exported[2]

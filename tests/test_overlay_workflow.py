from types import SimpleNamespace
import pytest
from xbetune import overlay_workflow as F,standalone_qualification as Q,native_overlay as N
from xbetune.patch import PatchError
from tests.synth import build

def test_default_create_never_requires_padding_scan(tmp_path,monkeypatch):
    p=tmp_path/"source.xbe";p.write_bytes(build())
    def no_legacy(*args,**kw):raise AssertionError("legacy padding path called")
    monkeypatch.setattr(F.D,"prepare",no_legacy)
    seen=[]
    def guided(path,root,mode,**kw):
        seen.append((path,root,mode,kw["helper"]))
        return {"schema":Q.SCHEMA,"status":"awaiting_control"}
    monkeypatch.setattr(Q,"prepare",guided)
    assert F.create(p,tmp_path,"advanced",helper="fixture")["status"]=="awaiting_control"
    assert seen==[(p,tmp_path,"advanced","fixture")]

def test_workspace_failure_does_not_retry_padding(tmp_path,monkeypatch):
    p=tmp_path/"source.xbe";p.write_bytes(build())
    def fail(*a,**kw):raise PatchError("XboxImageXploder header capacity")
    monkeypatch.setattr(Q,"prepare",fail)
    with pytest.raises(PatchError,match="Workspace preparation failed: XboxImageXploder"):F.create(p,tmp_path,"advanced")

def test_unresolved_graphics_preserves_native_report(tmp_path,monkeypatch):
    p=tmp_path/"source.xbe";p.write_bytes(build())
    def fail(*a,**kw):raise PatchError("No recognized Clear ABI")
    monkeypatch.setattr(Q,"prepare",fail)
    monkeypatch.setattr(N,"prepare",lambda *a,**kw:{"folder":str(tmp_path),"status":"native_selftest_prepared"})
    info=F.create(p,tmp_path,"advanced")
    assert info["overlay_installed"] is False and "Clear ABI" in info["drawing_path_blocker"]
    assert (tmp_path/"native-overlay-report.json").is_file()

def test_final_missing_is_not_success(tmp_path):
    from tests.test_standalone_qualification import fixture
    fixture(tmp_path)
    for _ in range(3):Q.record(tmp_path,"works")
    info=Q.record_final(tmp_path,"missing")
    assert info["status"]=="overlay_tested" and info["visibility_user_reported"]=="missing"
    with pytest.raises(PatchError):Q.record_final(tmp_path,"visible")

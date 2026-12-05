import struct
from xbetune import overlay_status as S,overlay_checkout as O,auto_pipeline as A
from xbetune.patch import PatchError
from tests.test_auto_pipeline import source,known_fixture,HW

def test_patcherror_fallback_and_report(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    folder,s=A.create(tmp_path/"sessions",source,HW);reports=tmp_path/"reports"
    A.report(folder,s,reports,"works")
    s,_=A.advance(folder,s,reports,str(tmp_path/"kb.json"))
    key=s["current"]["key"];sha=s["current"]["sha256"]
    def fail(*a,**kw):raise PatchError("Requires a unique named presentation call")
    monkeypatch.setattr(O,"prepare",fail)
    s,_=S.attempt(folder,s,mode="advanced",reviewed=True)
    assert s["current"]["key"]==key and s["current"]["sha256"]==sha
    assert s["current"]["overlay_status"]["reason"]=="presentation_unresolved"
    assert A.load(folder)["current"]["overlay_status"]["status"]=="not_installed"
    r=A.report(folder,s,reports,"works")
    assert r["overlay_status"]=={"requested":"advanced","status":"not_installed","reason":"presentation_unresolved","visibility":"unknown"}

def test_public_status_never_exposes_error_or_addresses():
    v=S.clean_public(dict(requested="advanced",status="not_installed",reason="other",visibility="unknown",detail="C:/private/game.xbe"))
    assert "detail" not in v
    assert S.clean_public({**v,"visibility":"visible"}) is None
    assert S.decode_execution(struct.pack("<III",3,2,1))["draw_return_observed"] is True
    assert S.decode_execution(bytes(12))["hook_execution_observed"] is None


def test_hidden_live_overlay_status_is_not_clean():
    from xbetune import overlay_status as S
    value=dict(requested="none",status="installed_bytes_verified",reason="none",visibility="unknown",live_mode_control=True)
    assert S.clean_public(value)==value
    assert S.clean_public({k:v for k,v in value.items() if k!="live_mode_control"}) is None
    current={"sha256":"a"*64,"overlay_status":{**value,"candidate_sha256":"a"*64}}
    assert "Starts hidden" in S.describe(current)[0]

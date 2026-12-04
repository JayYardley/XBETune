import copy
from xbetune import overlay_checkout as O,auto_pipeline as A,reports as R,report_triage
from xbetune.patch import Recipe
from tests.test_auto_pipeline import source,known_fixture,HW
import pytest

def test_overlay_checkout_is_separate(tmp_path,source,monkeypatch):
    original,lean,full=known_fixture(source,monkeypatch)
    folder,s=A.create(tmp_path/"sessions",source,HW);reports=tmp_path/"reports"
    A.report(folder,s,reports,"works")
    s,_=A.advance(folder,s,reports,str(tmp_path/"kb.json"))
    parent=copy.deepcopy(s["current"]);history=copy.deepcopy(s["history"])
    assert O.prepare(folder,s,mode="none")== (s,None)
    monkeypatch.setattr(O,"Analyzer",lambda *a,**k:type("Scan",(),{"run":lambda self:None})())
    monkeypatch.setattr(O,"target",lambda *_:(1280,720))
    def suggest(x,res,**kw):
        recs=[Recipe("mock-"+name,"test only",va,x.read_va(va,n),bytes([17])*n) for name,va,n in (("state",0x13a00,16),("code",0x11d00,32),("hook",0x11e00,5))]
        return (),recs,{"code_bytes":32,"state_bytes":16,"clear_calls_per_present":1}
    monkeypatch.setattr(O.C,"suggest",suggest)
    with pytest.raises(Exception):O.prepare(folder,s,mode="basic")
    s,_=O.prepare(folder,s,mode="advanced",reviewed=True)
    p,m=A.current_manifest(folder,s)
    assert m["testing_overlay"]["mode"]=="advanced" and s["overlay_parent"]==parent
    assert source.read_bytes()==original
    s=A.load(folder);r=A.report(folder,s,reports,"slow")
    assert s["current"]==parent and s["history"]==history and not s.get("overlay_parent")
    assert r["stage"]==O.STAGE and r["testing_overlay"]["mode"]=="advanced"
    assert len(report_triage.build(R.read_reports(reports))["overlay_controls"])==1
    assert A.current_manifest(folder,s)[0].read_bytes()==full
    s,_=O.prepare(folder,s,mode="basic",reviewed=True)
    O.restore_clean(folder,s)
    assert s["current"]==parent and s["history"]==history

def test_heartbeat_checkout_reporting_contract():
    base={"mode":"basic","parent_sha256":"a"*64,"code_bytes":2000,
          "state_bytes":2000,"clear_calls_per_present":2,"heartbeat":True}
    assert O.clean(base)==base
    assert O.clean({**base,"heartbeat_mailbox_va":0x12345678})==base
    assert O.clean({**base,"clear_calls_per_present":1}) is None
    assert O.clean({k:v for k,v in base.items() if k!="heartbeat"}) is None
    assert O.clean({**base,"heartbeat":False}) is None

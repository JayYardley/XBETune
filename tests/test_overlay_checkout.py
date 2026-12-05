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
        assert (kw['origin_x'],kw['origin_y'],kw['scale'])==O.C.COMPACT_GEOMETRY
        assert (kw['width'],kw['height'])==(1280,720)
        recs=[Recipe("mock-"+name,"test only",va,x.read_va(va,n),bytes([17])*n) for name,va,n in (("state",0x13a00,16),("code",0x11d00,32),("hook",0x11e00,5))]
        return (),recs,{"code_bytes":32,"state_bytes":16,"clear_calls_per_present":1}
    monkeypatch.setattr(O.C,"suggest",suggest)
    with pytest.raises(Exception):O.prepare(folder,s,mode="basic")
    s,_=O.prepare(folder,s,mode="advanced",reviewed=True)
    p,m=A.current_manifest(folder,s)
    assert m["testing_overlay"]["mode"]=="advanced" and s["overlay_parent"]==parent
    from xbetune import patch_config as C
    cfg=s["current"]["configuration"]
    assert cfg["name"]==parent["configuration"]["name"] and cfg["sha256"]!=parent["configuration"]["sha256"]
    assert cfg["hardware_defaults"]==parent["configuration"]["hardware_defaults"]
    C.verify(p.parent,cfg,[C.single_row(s["current"]["configuration_path"],m)])
    assert source.read_bytes()==original
    s=A.load(folder);r=A.report(folder,s,reports,"slow")
    assert s["current"]==parent and s["history"]==history and not s.get("overlay_parent")
    assert r["stage"]==O.STAGE and r["testing_overlay"]["mode"]=="advanced"
    assert r["configuration_identity"]["ini_sha256"]==cfg["sha256"]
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


def test_overlay_configuration_preserves_hardware_override(tmp_path):
    from xbetune import patch_config as C
    from xbetune.hardware_config import section_for,stock
    src="a"*64;parent="b"*64;child="c"*64;path="default.xbe"
    m=dict(source_sha256=src,patched_sha256=parent,stage="native",patch_ids=["mode","viewport"],target_resolution=[1280,720])
    row=C.single_row(path,m)
    key=section_for(path,src,"xbetune.ini")
    default=stock();override={key:{**default,"ram_mb":128}}
    import hashlib
    raw=C.render([row],"xbetune.ini",hardware_defaults=default,hardware_overrides=override)
    d=dict(name="xbetune.ini",sha256=hashlib.sha256(raw).hexdigest(),runtime_contract=2,hardware_defaults=default,hardware_overrides=override)
    (tmp_path/d["name"]).write_bytes(raw)
    overlay=dict(source_sha256=src,patched_sha256=child,stage=O.STAGE,patch_ids=[],target_resolution=[1280,720])
    cfg,rel,data=O.configuration_for(tmp_path,dict(configuration=d,configuration_path=path),m,overlay)
    assert rel==path and cfg["hardware_overrides"]==override
    assert overlay["patch_ids"]==["mode","viewport",O.STAGE]
    assert cfg["sha256"]==hashlib.sha256(data).hexdigest()!=d["sha256"]
    assert (tmp_path/d["name"]).read_bytes()==raw
    (tmp_path/d["name"]).write_bytes(raw+b"# tampered")
    with pytest.raises(C.ConfigError):O.configuration_for(tmp_path,dict(configuration=d,configuration_path=path),m,overlay)


def test_distinct_dimension_failure_and_exact_static_evidence(monkeypatch):
    from types import SimpleNamespace as N
    from xbetune import research_patch
    monkeypatch.setattr(research_patch,"_checked_immediate",lambda x,s:True)
    def f(w,h):
        return N(category="resolution_setup",data={"linked":True,"sites":[{"role":"width","imm":w},{"role":"height","imm":h}]})
    res=N(xbe=None,findings=[])
    m={"target_resolution":[1280,720]}
    with pytest.raises(O.LinkedTargetUnavailable):O.target(res,m)
    res.findings=[f(1280,720),f(640,480)]
    with pytest.raises(O.PatchError,match="Conflicting"):O.target(res,m)
    res.findings=[f(1280,720)]
    assert O.target(res,m)==(1280,720)
    b={"mode":"advanced","parent_sha256":"a"*64,"code_bytes":5000,"state_bytes":5000,"clear_calls_per_present":1,"dimension_source":"exact_ltcg_request_replay"}
    assert O.clean(b)==b
    assert O.clean({**b,"dimension_source":"guessed"}) is None

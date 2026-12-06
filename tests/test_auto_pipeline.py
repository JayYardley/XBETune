"""End-to-end automatic pipeline on synthetic original Xbox executables."""
from pathlib import Path
import json
import pytest
from xbetune import auto_pipeline as P,hd_catalog as hd,test_lab as lab,reports as R
from xbetune.xbe import Xbe
from tests.synth import build
from tests.test_test_lab import fake_rows,fake_analysis

HW={"environment":"original_xbox","ram_mb":64,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"stock","region":"NTSC"}
@pytest.fixture
def source(tmp_path):
    game=tmp_path/"original";game.mkdir()
    path=game/"default.xbe";path.write_bytes(build())
    return path

def known_fixture(source,monkeypatch):
    a=source.read_bytes();b=bytearray(a);b[-4:]=b"TEST";c=bytearray(b);c[-8:-4]=b"MORE"
    g={"id":"fixture","name":"Fixture","format":2,"size":len(a),"md5":hd.md5(a),"options":[{"id":"hd","label":"HD","default":True},{"id":"fps60","label":"FPS","default":True}],
       "sizes":[len(a),len(a)],"groups":[{"needs":[0],"runs":[[len(a)-4,a[-4:].hex(),"54455354"]]},{"needs":[1],"runs":[[len(a)-8,a[-8:-4].hex(),"4d4f5245"]]}],"combos":{"00":hd.md5(a),"10":hd.md5(b),"11":hd.md5(c)}}
    monkeypatch.setattr(hd,"load_catalog",lambda:[g])
    return a,bytes(b),bytes(c)

def test_known_pipeline_baseline_failure_refine_resume_success(tmp_path,source,monkeypatch):
    original,lean,full=known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    reports=tmp_path/"reports";kb=str(tmp_path/"kb.json")
    with pytest.raises(P.PipelineError):P.advance(folder,s,reports,kb)
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,kb)
    assert s["phase"]=="test"
    output,m=P.current_manifest(folder,s)
    assert output.read_bytes()==full and m["author"]=="Mulzoffh"
    with pytest.raises(P.PipelineError):P.advance(folder,s,reports,kb)
    s=P.load(folder);P.report(folder,s,reports,"black_screen",audio="yes")
    s,_=P.advance(folder,P.load(folder),reports,kb)
    second,m=P.current_manifest(folder,s)
    assert second!=output and second.read_bytes()==lean and source.read_bytes()==original
    P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,kb)
    assert s["phase"]=="complete" and len(R.read_reports(reports))==3
    assert any(r["audio"]=="yes" and r["patched_sha256"]==hd.sha256(full) for r in R.read_reports(reports))

def test_baseline_failure_blocks_and_modified_input_rejected(tmp_path,source,monkeypatch):
    original,_,_=known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    P.report(folder,s,tmp_path/"reports","crash")
    assert s["phase"]=="blocked" and not list(folder.glob("test-*"))
    folder,s=P.create(tmp_path/"sessions",source,HW)
    P.report(folder,s,tmp_path/"reports","works")
    data=bytearray(original);data[-4:]=b"EDIT";source.write_bytes(data)
    with pytest.raises(P.PipelineError,match="changed"):P.advance(folder,s,tmp_path/"reports",str(tmp_path/"kb.json"))
    assert not list(folder.glob("test-*"))

def test_generated_pipeline_progression_and_hash_check(tmp_path,source,monkeypatch):
    monkeypatch.setattr(hd,"load_catalog",lambda:[])
    res=fake_analysis();res.xbe=Xbe.load(str(source))
    monkeypatch.setattr(lab,"build_plan",lambda *a:fake_rows(res.xbe))
    monkeypatch.setattr(lab,"memory_recovery_variants",lambda *a,**k:[])
    folder,s=P.create(tmp_path/"sessions",source,HW);report_dir=tmp_path/"reports"
    P.report(folder,s,report_dir,"works")
    s,_=P.advance(folder,s,report_dir,str(tmp_path/"kb.json"),analysis=res)
    first,m=P.current_manifest(folder,s);assert m["stage"]=="display"
    P.report(folder,s,report_dir,"no_improvement")
    s,_=P.advance(folder,s,report_dir,str(tmp_path/"kb.json"),analysis=res)
    second,m=P.current_manifest(folder,s);assert m["stage"]=="surfaces" and second!=first
    second.write_bytes(source.read_bytes())
    with pytest.raises(P.PipelineError,match="changed"):P.report(folder,s,report_dir,"works")

def test_no_patch_reports_and_no_fake_output(tmp_path,source,monkeypatch):
    monkeypatch.setattr(hd,"load_catalog",lambda:[])
    res=fake_analysis(linked=False);res.xbe=Xbe.load(str(source))
    monkeypatch.setattr(lab,"build_plan",lambda *a:fake_rows(res.xbe))
    monkeypatch.setattr(lab,"memory_recovery_variants",lambda *a,**k:[])
    folder,s=P.create(tmp_path/"sessions",source,HW)
    P.report(folder,s,tmp_path/"reports","works")
    s,_=P.advance(folder,s,tmp_path/"reports",str(tmp_path/"kb.json"),analysis=res)
    assert s["phase"]=="blocked" and not list(folder.glob("test-*"))
    assert any(r["outcome"]=="no_patch" for r in R.read_reports(tmp_path/"reports"))

def test_full_game_copy_dependency_gate(tmp_path,source,monkeypatch):
    import xbetune.media_dependencies as deps
    original=source.read_bytes();patched=tmp_path/"patched.xbe";data=bytearray(original);data[-4:]=b"TEST";patched.write_bytes(data)
    (source.parent/"asset.dat").write_bytes(b"asset")
    m={"source_sha256":hd.sha256(original),"patched_sha256":hd.sha256(data)}
    monkeypatch.setattr(deps,"require",lambda p:{"ready":True})
    P.prepare_game_copy(source.parent,patched,tmp_path/"test-game",m)
    assert (tmp_path/"test-game"/"asset.dat").read_bytes()==b"asset"
    assert (tmp_path/"test-game"/"default.xbe").read_bytes()==data and source.read_bytes()==original
    def blocked(p):raise deps.DependencyError("Missing asset")
    monkeypatch.setattr(deps,"require",blocked)
    with pytest.raises(deps.DependencyError):P.prepare_game_copy(source.parent,patched,tmp_path/"blocked",m)
    assert not (tmp_path/"blocked").exists()

def test_default_ui_single_path(tmp_path,source,monkeypatch):
    from PySide6 import QtWidgets as W,QtCore as C
    from xbetune import auto_pipeline_ui as UI
    app=W.QApplication.instance() or W.QApplication([])
    local=C.QSettings(str(tmp_path/"test.ini"),C.QSettings.IniFormat);monkeypatch.setattr(UI,"settings",lambda:local)
    known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    w=UI.AutomaticWindow(str(tmp_path/"kb.json"),resume=False,root=tmp_path/"sessions",report_dir=tmp_path/"reports")
    w.resume_session(folder)
    assert w.title.text()=="Configure prerequisites and begin"
    assert w.online_warning.isHidden()
    calls=[]
    monkeypatch.setattr(w,"advance",lambda:calls.append("advance"))
    w.analysis_started(P.begin_analysis(folder,w.session))
    app.processEvents()
    assert calls==["advance"]
    assert not w.session["reports"]
    assert w.session["phase"]=="prepare"
    assert not P.baseline_observed(w.session)
    assert P.confirmed_baseline(w.session)
    assert w.session["history"][0]["evidence"]=="assumed_working"
    assert "Test the original game" not in w.title.text()
    s,_=P.advance(folder,w.session,w.report_dir,w.kb_path)
    w.advanced_result((s,None))
    assert w.session["phase"]=="test" and "ready" in w.title.text().lower()
    assert not w.online_warning.isHidden()
    assert "Insignia" in w.online_warning.toolTip() and "everyone" in w.online_warning.toolTip()
    assert "Insignia" in w.activity.toPlainText()
    assert not w.findChildren(W.QTabWidget)
    w.close()


def test_session_bundle_and_legacy_compatibility(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    root=tmp_path/"reports"
    P.report(folder,s,root,"works")
    s,_=P.advance(folder,s,root,str(tmp_path/"kb.json"))
    P.report(folder,s,root,"black_screen")
    records=P.session_reports(s,root)
    title,body=R.session_issue(records)
    found=R.parse_issue_reports({"title":title,"body":body,"number":7})
    assert len(found)==2 and all(r["issue"]==7 for r in found)
    assert R.parse_issue({"title":title,"body":body})["outcome"]=="works"
    assert str(source) not in body

def test_incomplete_media_blocks_results_and_retries_same_patch(tmp_path,source,monkeypatch):
    import xbetune.media_dependencies as deps
    known_fixture(source,monkeypatch)
    def blocked(path):raise deps.DependencyError("Missing data")
    monkeypatch.setattr(deps,"require",blocked)
    folder,s=P.create(tmp_path/"sessions",source.parent,HW)
    root=tmp_path/"reports"
    P.report(folder,s,root,"works")
    s,_=P.advance(folder,s,root,str(tmp_path/"kb.json"))
    assert s["current"]["media_pending"]
    with pytest.raises(P.PipelineError,match="unfinished"):P.report(folder,s,root,"works")
    previous=s["current"]["sha256"]
    monkeypatch.setattr(deps,"require",lambda path:{"ready":True})
    s=P.retry_media(folder,s)
    assert not s["current"]["media_pending"] and s["current"]["sha256"]==previous
    assert (folder/s["current"]["directory"]/"game"/"default.xbe").is_file()


def test_known_failure_exhaustion_falls_back_to_independent_analysis(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    res=fake_analysis();res.xbe=Xbe.load(str(source))
    monkeypatch.setattr(lab,"build_plan",lambda *a:fake_rows(res.xbe))
    monkeypatch.setattr(lab,"memory_recovery_variants",lambda *a,**k:[])
    folder,s=P.create(tmp_path/"sessions",source,HW);root=tmp_path/"reports";kb=str(tmp_path/"kb.json")
    P.report(folder,s,root,"works")
    for _ in range(2):
        s,_=P.advance(folder,s,root,kb,analysis=res)
        assert s["current"]["key"].startswith("hd:")
        P.report(folder,s,root,"black_screen")
    s,_=P.advance(folder,s,root,kb,analysis=res)
    assert s["phase"]=="test" and s["current"]["key"].startswith("plan:")
    assert P.current_manifest(folder,s)[1]["stage"]=="display"
    P.report(folder,s,root,"no_improvement")
    s,_=P.advance(folder,s,root,kb,analysis=res)
    assert P.current_manifest(folder,s)[1]["stage"]=="surfaces"

def test_community_refresh_is_bounded_and_offline_safe(tmp_path,monkeypatch):
    calls=[]
    def fetch(max_pages):
        calls.append(max_pages);return [],False
    monkeypatch.setattr(R,"fetch_shared",fetch)
    P.refresh_evidence(tmp_path)
    P.refresh_evidence(tmp_path)
    assert calls==[2]
    assert (tmp_path/"shared-cache.json").exists()
    def fail(max_pages):raise OSError("offline")
    monkeypatch.setattr(R,"fetch_shared",fail)
    P.refresh_evidence(tmp_path/"offline")


def test_target_profile_required_unknown_valid(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    with pytest.raises(P.PipelineError,match="target Xbox"):P.create(tmp_path/"sessions",source,{})
    unknown=dict(environment="unknown",ram_mb=None,cpu_mhz=None,encoder="unknown",cable="unknown",bios="unknown",region="unknown")
    folder,s=P.create(tmp_path/"sessions",source,unknown)
    assert s["hardware_confirmed"] and s["hardware"]==unknown
    P.report(folder,s,tmp_path/"reports","works",environment="original_xbox")
    s.pop("hardware_confirmed")
    with pytest.raises(P.PipelineError,match="target Xbox"):P.advance(folder,s,tmp_path/"reports",str(tmp_path/"kb.json"))


def test_resume_existing_session_after_dependency_hotfix(tmp_path,source,monkeypatch):
    from xbetune import media_dependencies as deps
    raw=bytearray(source.read_bytes())
    noise=b"!/\0#\\\0$C\\*\0"+"0C/".encode()+b"\0optional/subfolder/\0"
    raw[0x2240:0x2240+len(noise)]=noise
    source.write_bytes(raw)
    (source.parent/"asset.dat").write_bytes(b"asset")
    original,_,_=known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source.parent,HW)
    reports=tmp_path/"reports"
    baseline=P.report(folder,s,reports,"works")
    require=deps.require
    def old_gate(path):raise deps.DependencyError("Missing or unresolved game dependencies: default.xbe -> !/")
    monkeypatch.setattr(deps,"require",old_gate)
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert s["current"]["media_pending"]
    old=s["current"]["sha256"];directory=s["current"]["directory"]
    monkeypatch.setattr(deps,"require",require)
    s=P.retry_media(folder,P.load(folder))
    assert not s["current"]["media_pending"] and s["current"]["sha256"]==old
    assert s["current"]["directory"]==directory and s["reports"]==[baseline["report_id"]]
    assert (folder/directory/"game"/"asset.dat").read_bytes()==b"asset"
    assert source.read_bytes()==original

def test_pending_retry_button_visible_outside_scroll(tmp_path,source,monkeypatch):
    from PySide6 import QtWidgets as W,QtCore as C
    from xbetune import auto_pipeline_ui as UI,media_dependencies as deps
    app=W.QApplication.instance() or W.QApplication([])
    local=C.QSettings(str(tmp_path/"retry.ini"),C.QSettings.IniFormat)
    monkeypatch.setattr(UI,"settings",lambda:local)
    known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source.parent,HW)
    reports=tmp_path/"reports";P.report(folder,s,reports,"works")
    def blocked(path):raise deps.DependencyError("Missing assets\n"+"noise\n"*200)
    monkeypatch.setattr(deps,"require",blocked)
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    w=UI.AutomaticWindow(str(tmp_path/"kb.json"),resume=False,root=tmp_path/"sessions",report_dir=reports)
    try:
        w.resume_session(folder);w.show();app.processEvents()
        assert w.retry_btn.isVisible() and w.retry_btn.isEnabled()
        assert w.retry_btn.parentWidget() is w.centralWidget()
        assert "noise" not in w.description.text()
    finally:w.close();w.deleteLater();app.processEvents()


def test_working_original_debug_references_do_not_block_automatic_test(tmp_path,source,monkeypatch):
    from tests.test_media_dependencies import sample
    source.write_bytes(sample(b"systemdata\\bump_light.tga",b"systemdata\\muteki01.tga",b"systemdata\\wave02.bmp",b"systemdata\\yurayuraTest.bmp"))
    (source.parent/"asset.dat").write_bytes(b"asset")
    (source.parent/"empty").mkdir()
    original,_,_=known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source.parent,HW)
    reports=tmp_path/"reports";baseline=P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    assert s["phase"]=="test" and not s["current"]["media_pending"]
    assert "4 unresolved static path" in s["current"]["media_note"]
    assert s["reports"]==[baseline["report_id"]]
    assert (folder/s["current"]["directory"]/"game"/"empty").is_dir()
    assert source.read_bytes()==original


def test_startup_failure_prefers_exact_isolation_over_unrelated_experiment():
    from types import SimpleNamespace
    from xbetune.patch import Recipe
    a=Recipe("a","a",0x10000,b"a",b"A")
    b=Recipe("b","b",0x10001,b"b",b"B")
    c=Recipe("c","c",0x10002,b"c",b"C")
    d=Recipe("d","d",0x10003,b"d",b"D")
    def candidate(name,recipes,score=0,stage="research-test"):
        return P.Candidate("plan:"+name,stage,"generated",SimpleNamespace(recipes=recipes),name,score)
    parent=candidate("parent",(a,b,c,d))
    old=candidate("old",(a,))
    repeats=candidate("repeats",(a,b),100)
    isolated=candidate("isolated",(c,d))
    unrelated=candidate("unrelated",(Recipe("x","x",0x10002,b"c",b"X"),),1000)
    history=[{"key":old.key,"outcome":"black_screen","stage":old.stage},
             {"key":parent.key,"outcome":"freeze","stage":parent.stage}]
    options=[parent,old,repeats,isolated,unrelated]
    assert P.select_next(options,{"history":history})[0]==isolated
    extra=Recipe("extra","extra",0x10005,b"e",b"E")
    memory=candidate("memory",(a,b,c,d,extra),0,"research-memory-recovery-test")
    assert P.select_next(options+[memory],{"history":history})[0]==memory
    for code in ("audio_without_picture","graphics_call_error","contiguous_constraints_unknown","zero_size_allocation"):
        assert P.select_next(options+[memory],{"history":history},{"code":code,"memory_priority":False})[0]==isolated
    assert P.select_next(options+[memory],{"history":history},{"code":"post_failure_shortfall","memory_priority":True})[0]==memory
    unrelated_memory=candidate("other-memory",(b,extra),999,"research-memory-recovery-other")
    assert P.select_next(options+[unrelated_memory],{"history":history})[0]==isolated
    assert P.select_next([parent,memory],{"history":history},{"code":"graphics_call_error"})[0]==memory
    # A previously failing subset is a soft penalty, not a ban.
    assert P.select_next([parent,old,repeats],{"history":history})[0]==repeats

def test_isolation_never_splits_atomic_groups_or_drops_dependencies():
    from types import SimpleNamespace
    from xbetune.patch import Recipe
    a=Recipe("a","a",0x10000,b"a",b"A",group="pair")
    b=Recipe("b","b",0x10001,b"b",b"B",group="pair")
    c=Recipe("c","c",0x10002,b"c",b"C",depends_on=["a"])
    def candidate(recipes):
        return P.Candidate("plan:test","research-test","generated",SimpleNamespace(recipes=recipes),"test")
    parent=candidate((a,b,c))
    assert P.isolation_rank(candidate((a,)),parent,[]) is None
    assert P.isolation_rank(candidate((c,)),parent,[]) is None
    assert P.isolation_rank(candidate((a,b)),parent,[])==(0,0)
    assert P.isolation_rank(parent,parent,[]) is None

def test_render_replaces_action_host_before_deferred_delete(tmp_path,source,monkeypatch):
    from PySide6 import QtWidgets as W,QtCore as C
    from xbetune import auto_pipeline_ui as UI,report_ui
    app=W.QApplication.instance() or W.QApplication([])
    local=C.QSettings(str(tmp_path/"render.ini"),C.QSettings.IniFormat)
    local.setValue("auto_report_drafts",True)
    monkeypatch.setattr(UI,"settings",lambda:local)
    known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    reports=tmp_path/"reports";P.report(folder,s,reports,"works")
    s,_=P.advance(folder,s,reports,str(tmp_path/"kb.json"))
    w=UI.AutomaticWindow(str(tmp_path/"kb.json"),resume=False,root=tmp_path/"sessions",report_dir=reports)
    opened=[];monkeypatch.setattr(report_ui,"preview_session",lambda *a:opened.append(a))
    monkeypatch.setattr(w,"advance",lambda:None)
    try:
        w.resume_session(folder);w.show();app.processEvents()
        old=w.action_host;buttons=old.findChildren(W.QPushButton)
        assert buttons and old.isVisible()
        w.render()
        assert old.isHidden() and old.parent() is None and not old.isEnabled()
        assert not any(b.isVisible() for b in buttons)
        for _ in range(3):w.render()
        assert w.body.parentWidget().findChildren(W.QWidget,"automaticActionHost",C.Qt.FindDirectChildrenOnly)==[w.action_host]
        assert sum(b.text()=="Something worked" for b in w.findChildren(W.QPushButton))==1
        assert not local.contains("auto_report_drafts")
        w.record("black_screen")
        assert not opened
        assert len(w.session["reports"])==2
        w.share();assert len(opened)==1
    finally:w.close();w.deleteLater();app.processEvents()

def test_initial_analysis_skips_manual_boot_without_claiming_evidence(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    original=source.read_bytes()
    # Also exercise old sessions which had already reached the redundant screen.
    s["prerequisites_started"]=True;P.save(folder,s)
    s=P.begin_analysis(folder,s)
    assert s["phase"]=="prepare" and s["prerequisites_started"]
    assert P.confirmed_baseline(s) and not P.baseline_observed(s)
    assert not s["reports"] and s["history"][0]["boot_verified"] is False
    assert source.read_bytes()==original
    assert P.load(folder)["history"]==s["history"]
    assert "baseline_assumed" in (folder/"session-events.jsonl").read_text() if (folder/"session-events.jsonl").exists() else True

def test_cancelled_initial_analysis_does_not_assume_boot(tmp_path,source,monkeypatch):
    known_fixture(source,monkeypatch)
    folder,s=P.create(tmp_path/"sessions",source,HW)
    s=P.begin_analysis(folder,s,stopped=lambda:True)
    assert s["phase"]=="baseline" and not s["history"] and not s["reports"]

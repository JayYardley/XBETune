from xbetune.workflow_view import transfer_location,event_text

def test_transfer_paths(tmp_path):
    root=tmp_path/"test-1";root.mkdir();(root/"changes").mkdir();(root/"game").mkdir()
    assert transfer_location(tmp_path,{"directory":root.name,"incremental":True})==root/"changes"
    assert transfer_location(tmp_path,{"directory":root.name,"game_folder":"game"})==root/"game"
    assert transfer_location(tmp_path,{"directory":root.name})==root
    (root/"test.iso").touch()
    assert transfer_location(tmp_path,{"directory":root.name,"disc":"test.iso","incremental":True})==root

def test_readable_activity():
    assert not event_text({"event":"session_saved"})
    assert "Checking heaps" in event_text({"event":"operation_progress","message":"Checking heaps"})
    assert "One\n\nTwo" in event_text({"event":"workflow_summary","details":["One","Two"]})
    assert "black_screen" in event_text({"event":"test_observation","observation":{"outcome":"black_screen"}})


def test_checklist_event_is_not_test_result():
    line=event_text({"event":"checklist_updated","check":"gameplay","checked":True})
    assert "Gameplay" in line and "checked" in line and "Test result" not in line


def test_compact_step_controls_and_checklist(tmp_path,monkeypatch):
    import os,pytest
    os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtWidgets as W,QtCore as C
    from xbetune.auto_pipeline_ui import AutomaticWindow
    from xbetune import auto_pipeline as P
    from tests.synth import build
    app=W.QApplication.instance() or W.QApplication([])
    game=tmp_path/"game";game.mkdir();source=game/"default.xbe";source.write_bytes(build())
    hw={"environment":"original_xbox","ram_mb":64,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"stock","region":"NTSC"}
    folder,s=P.create(tmp_path/"sessions",source,hw)
    w=AutomaticWindow(resume=False,root=tmp_path/"sessions",report_dir=tmp_path/"reports")
    try:
        w.folder=folder;w.session=s
        s["current"]={"directory":"test-fixture"}
        w.clear_actions();w.transfer_controls(True,False);w.result_controls()
        buttons={b.text():b for b in w.action_host.findChildren(W.QPushButton)}
        assert {"Send to Xbox…","Open files to copy…","The checks I tried worked","I found a problem","Finish testing later"}<=set(buttons)
        assert buttons["Send to Xbox…"].maximumWidth()<=420
        for name in ("Send to Xbox…","Open files to copy…","The checks I tried worked","I found a problem"):
            item=w.actions.itemAt(w.actions.indexOf(buttons[name]))
            assert item.alignment() & C.Qt.AlignHCenter
        checklist=w.action_host.findChildren(W.QGroupBox)[0]
        assert checklist.maximumWidth()==560
        assert w.actions.itemAt(w.actions.indexOf(checklist)).alignment() & C.Qt.AlignHCenter
        labels=[b.text() for b in w.action_host.findChildren(W.QLabel)]
        assert "1. Copy the test to your Xbox" in labels and "2. Play, then record what happened" in labels
        check=w.action_host.findChildren(W.QCheckBox)[0];check.setChecked(True)
        assert P.load(folder)["ui_checklists"]["test-fixture"]==["startup"]
        assert P.load(folder)["reports"]==[]
        w.clear_actions();w.result_controls()
        assert w.action_host.findChildren(W.QCheckBox)[0].isChecked()
    finally:
        w.close();w.deleteLater();app.processEvents()


def test_old_redacted_inventory_replaced_by_local_scan_details(tmp_path):
    import json
    from xbetune.workflow_view import inventory_details
    ref=r"D:\\levels\\extra.xbe"
    (tmp_path/"executable-scope.json").write_text(json.dumps({"members":[{"path":"default.xbe","references":[{"text":ref}]}],"missing_targets":[ref],"warning":"Optional files may be absent."}),encoding="utf-8")
    details=inventory_details(tmp_path)
    assert ref in "\n".join(details)
    row={"event":"workflow_summary","details":["default.xbe — possible launch targets: [local path]","Not found: [local path]","Original patch preserved."]}
    assert "[local path]" not in event_text(row,has_local_inventory=True)
    assert "Original patch preserved." in event_text(row,has_local_inventory=True)
    assert ref in event_text({"event":"workflow_inventory","details":details})


def test_wrapped_checklist_never_clips_at_supported_window_sizes(tmp_path):
    import os,pytest
    os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtWidgets as W,QtCore as C
    from xbetune.auto_pipeline_ui import AutomaticWindow
    from xbetune.style import stylesheet
    app=W.QApplication.instance() or W.QApplication([])
    w=AutomaticWindow(resume=False,root=tmp_path/"sessions",report_dir=tmp_path/"reports")
    w.setStyleSheet(stylesheet(True))
    try:
        w.folder=tmp_path
        w.session={"current":{"directory":"test-fixture"}}
        w.clear_actions();w.transfer_controls(True,False);w.result_controls()
        w.action_host.findChild(W.QToolButton,"checklistToggle").setChecked(True)
        w.show()
        for width,height in ((630,500),(800,600),(850,760),(1660,900),(630,500)):
            w.resize(width,height)
            for _ in range(4):app.processEvents()
            panel=w.action_host.findChild(W.QGroupBox,"testingChecklist")
            note=panel.findChild(W.QLabel,"testingChecklistInstructions")
            first=panel.findChildren(W.QCheckBox)[0]
            assert note.width()>0 and note.height()>=note.heightForWidth(note.width())
            assert first.geometry().top()>note.geometry().bottom()
            assert first.parentWidget().rect().contains(first.geometry())
        # Also exercise larger font metrics (DPI/accessibility).
        font=note.font();font.setPointSize(font.pointSize()+4);note.setFont(font)
        for _ in range(4):app.processEvents()
        assert note.height()>=note.heightForWidth(note.width())
        assert first.geometry().top()>note.geometry().bottom()
    finally:
        w.session=None;w.close();w.deleteLater();app.processEvents()

def test_native_emulator_primary_action_and_auto_dispatch(tmp_path,monkeypatch):
    import os,pytest
    os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtWidgets as W
    from xbetune.auto_pipeline_ui import AutomaticWindow
    from xbetune import auto_pipeline as P,native_continuation as N
    from tests.synth import build
    app=W.QApplication.instance() or W.QApplication([])
    game=tmp_path/"game";game.mkdir();(game/"default.xbe").write_bytes(build())
    hw={"environment":"original_xbox","ram_mb":64,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"Cerbios debug","region":"NTSC"}
    folder,s=P.create(tmp_path/"sessions",game,hw)
    s.update(phase="prepare",history=[{"key":"baseline","outcome":"works"}],baseline_overlay_result={"outcome":"not_qualified"})
    w=AutomaticWindow(resume=False,root=tmp_path/"sessions",report_dir=tmp_path/"reports")
    monkeypatch.setattr(N,"pending",lambda *a,**kw:{"kind":"allocation_observation"})
    try:
        w.folder=folder;w.session=s
        monkeypatch.setattr(w,"native_emulator_inputs",lambda:(None,"Xemu firmware setup required"))
        w._render_page()
        buttons={b.text():b for b in w.action_host.findChildren(W.QPushButton)}
        assert "Run diagnostic in xemu" in buttons
        assert buttons["Run diagnostic in xemu"].objectName()=="primaryButton"
        assert not {"Open next diagnostic test","Read running diagnostic"}&set(buttons)
        assert w.credits.isHidden()
        calls=[]
        monkeypatch.setattr(w,"native_emulator_inputs",lambda:((str(game),"xemu","firmware","packer",""),""))
        monkeypatch.setattr(w,"start_worker",lambda action,args,cb:calls.append((action,args)))
        w.advance()
        assert len(calls)==1 and calls[0][0]=="native_xemu"
        assert calls[0][1][1]["source"]==str(game)
        s["native_continuation"]={"emulator_attempted":True}
        w.advance()
        assert len(calls)==1
        buttons["Run diagnostic in xemu"].click()
        assert len(calls)==2
    finally:
        w.session=None;w.close();w.deleteLater();app.processEvents()

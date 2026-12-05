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
    from PySide6 import QtWidgets as W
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
        assert {"Auto-transfer patch","Manually transfer patch","Something worked","Something didn’t work"}<=set(buttons)
        assert buttons["Auto-transfer patch"].maximumWidth()<=420
        labels=[b.text() for b in w.action_host.findChildren(W.QLabel)]
        assert "Step 1: Send files for testing" in labels and "Step 2: Report findings" in labels and "or" in labels
        check=w.action_host.findChildren(W.QCheckBox)[0];check.setChecked(True)
        assert P.load(folder)["ui_checklists"]["test-fixture"]==["startup"]
        assert P.load(folder)["reports"]==[]
        w.clear_actions();w.result_controls()
        assert w.action_host.findChildren(W.QCheckBox)[0].isChecked()
    finally:
        w.close();w.deleteLater();app.processEvents()

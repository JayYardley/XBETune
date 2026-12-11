"""Qt entry-only qualification: no games, network or transfer touched by UI."""
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")

import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune import auto_pipeline_ui as UI


def test_menu_action_uses_one_worker_and_retains_current_game(tmp_path,monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    w=UI.AutomaticWindow(resume=False,root=tmp_path/"sessions",
                         report_dir=tmp_path/"reports")
    try:
        folder=tmp_path/"current";folder.mkdir()
        w.folder=folder
        w.session={"id":"a"*32,"phase":"test",
                   "current":{"sha256":"b"*64,
                              "key":"multi:"+"b"*64,
                              "directory":"test-multi-check"}}
        tasks=[]
        monkeypatch.setattr(w,"start_worker",
                            lambda action,args,callback:tasks.append(
                                (action,args,callback)))
        w.qualify_companion_entry()
        assert len(tasks)==1 and tasks[0][0]=="qualify_companion_entry"
        assert tasks[0][1][0]==folder
        assert tasks[0][1][1]["id"]=="a"*32
        assert tasks[0][1][1] is not w.session
        bundle=folder/"companion-entry-test";bundle.mkdir()
        opened=[]
        monkeypatch.setattr(UI.G.QDesktopServices,"openUrl",
                            lambda uri:opened.append(uri.toLocalFile()) or True)
        tasks[0][2]({"generated":2,"blocked":1,"folder":str(bundle)})
        assert [UI.Path(p) for p in opened]==[bundle]
        assert "2 prepared" in w.status.text()
        assert "not changed" in w.status.text()
        # A finished worker from another selected test must not open a
        # stale qualification folder, approve launch, or overwrite status.
        w.session["current"]["sha256"]="c"*64
        tasks[0][2]({"generated":2,"blocked":1,"folder":str(bundle)})
        assert len(opened)==1 and "selected test changed" in w.status.text()
        w.session["phase"]="complete"
        w.qualify_companion_entry()
        assert len(tasks)==1
    finally:
        w.session=None;w.close();w.deleteLater();app.processEvents()


def test_completed_research_disc_is_marked_readback_only_not_boot_qualified(
        tmp_path,monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    w=UI.AutomaticWindow(resume=False,root=tmp_path/"sessions",
                         report_dir=tmp_path/"reports")
    try:
        w.folder=tmp_path
        w.session={"id":"q","phase":"test",
                   "current":{"key":"multi:"+("a"*64),
                              "sha256":"a"*64}}
        identity=("q","multi:"+("a"*64),"a"*64)
        p=tmp_path/"entry-reviewed";p.mkdir()
        monkeypatch.setattr(UI.G.QDesktopServices,"openUrl",
                            lambda *args:True)
        w.entry_qualification_ready(identity,{
            "folder":str(p),"generated":2,"blocked":0,
            "game_copy":{"status":"copied_complete_selected_game"},
            "xiso":{"status":"complete_iso_full_readback_verified"}})
        text=w.status.text()
        assert "2 prepared" in text
        assert "complete game copy" in text
        assert "independently read back" in text
        assert "gameplay has NOT been tested" in text
        assert "not changed" in text
    finally:
        w.session=None;w.close();w.deleteLater();app.processEvents()


def test_blocked_report_does_not_auto_open_any_folder(tmp_path,monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    w=UI.AutomaticWindow(resume=False,root=tmp_path/"sessions",
                         report_dir=tmp_path/"reports")
    try:
        w.folder=tmp_path
        w.session={"id":"x","phase":"test",
                   "current":{"key":"plan:test","sha256":"f"*64}}
        identity=("x","plan:test","f"*64)
        opened=[]
        monkeypatch.setattr(UI.G.QDesktopServices,"openUrl",
                            lambda uri:opened.append(uri) or True)
        w.entry_qualification_ready(identity,{
            "folder":str(tmp_path),"generated":0,"blocked":3})
        assert not opened and "3 unsupported" in w.status.text()
        assert "No networked Companion" in w.status.text()
    finally:
        w.session=None;w.close();w.deleteLater();app.processEvents()

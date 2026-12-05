import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W

def test_overlay_default_mode_and_heartbeat():
    from xbetune.diag_overlay_ui import OverlayWindow
    app=W.QApplication.instance() or W.QApplication([])
    win=OverlayWindow(resume=False)
    try:
        assert win.mode()=="basic"
        assert win.heartbeat.isEnabled()
        assert not win.heartbeat.isChecked()
        assert win.modes.button(0) is None
        win.modes.button(2).setChecked(True)
        assert win.heartbeat.isEnabled()
    finally:
        win.close();win.deleteLater();app.processEvents()

def test_standalone_launcher_startup_contract(monkeypatch):
    import sys
    from tools.launch_diag_overlay import main
    monkeypatch.setattr(sys,"argv",["diag-overlay-patcher","--self-test"])
    main()


def test_one_create_action_and_inline_progress(tmp_path,monkeypatch):
    from xbetune.diag_overlay_ui import OverlayWindow
    from xbetune import standalone_qualification as Q
    from tests.test_standalone_qualification import fixture
    fixture(tmp_path)
    app=W.QApplication.instance() or W.QApplication([])
    win=OverlayWindow(resume=False)
    # Isolate session preferences from other GUI tests and actual user data.
    from PySide6.QtCore import QSettings
    win.settings=QSettings(str(tmp_path/"prefs.ini"),QSettings.IniFormat)
    try:
        win.show();app.processEvents()
        assert win.patch.isVisible() and not win.test_panel.isVisible()
        assert not any(b.isVisible() and b.text() in ("Check compatibility","Continue guided overlay test…","Browse allocator…") for b in win.findChildren(W.QPushButton))
        win.finished_result(Q.current(tmp_path))
        assert not win.setup.isVisible() and win.test_panel.isVisible()
        assert win.test_file.text()==Q.PARENT_NAME and win.pass_btn.isVisible() and not win.missing_btn.isVisible()
        win.pass_btn.click()
        assert win.test_file.text()=="hook-only-01.xbe"
        win.pass_btn.click();win.pass_btn.click()
        assert win.test_file.text()==Q.FINAL and win.missing_btn.isVisible()
        win.missing_btn.click()
        assert Q.current(tmp_path)["final_outcome"]=="missing" and not win.pass_btn.isVisible()
        win.new_session()
        assert win.setup.isVisible() and not win.test_panel.isVisible()
    finally:
        win.close();win.deleteLater();app.processEvents()

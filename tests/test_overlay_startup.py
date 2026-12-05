import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W

def test_overlay_default_mode_and_heartbeat():
    from xbetune.diag_overlay_ui import OverlayWindow
    app=W.QApplication.instance() or W.QApplication([])
    win=OverlayWindow()
    try:
        assert win.mode()=="basic"
        assert win.heartbeat.isEnabled()
        assert not win.heartbeat.isChecked()
        win.modes.button(0).setChecked(True)
        assert not win.heartbeat.isEnabled()
        win.modes.button(2).setChecked(True)
        assert win.heartbeat.isEnabled()
    finally:
        win.close();win.deleteLater();app.processEvents()

def test_standalone_launcher_startup_contract(monkeypatch):
    import sys
    from tools.launch_diag_overlay import main
    monkeypatch.setattr(sys,"argv",["diag-overlay-patcher","--self-test"])
    main()

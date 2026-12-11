"""Release invariant: both original creators stay visible in all frontends."""
from pathlib import Path
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest

ROOT=Path(__file__).resolve().parents[1]
REQUIRED=("mulzoffh","Xbox HD Patcher","Grimdoomer","XboxImageXploder","XbSymbolDatabase","xemu","xdvdfs","xverter","nxdk")

def assert_credits(text):
    for item in REQUIRED:assert item in text, item

def test_permanent_repository_and_package_attribution():
    for name in ("README.md","AGENTS.md","docs/README-DEBUG.txt","docs/README-DIAG-OVERLAY.txt","docs/README-INI-EDITOR.txt","docs/THIRD-PARTY-NOTICES.md"):
        content=(ROOT/name).read_text(encoding="utf-8")
        assert_credits(content)
        assert "extensive research" in content
        assert "https://github.com/mulzoffh/xbox-hd-patcher" in content
        assert "https://github.com/grimdoomer/XboxImageXploder" in content
    assert "all future revisions" in (ROOT/"AGENTS.md").read_text(encoding="utf-8")

def test_actual_front_pages_and_about(tmp_path):
    pytest.importorskip("PySide6")
    from PySide6 import QtWidgets as W
    from xbetune.gui import MainWindow
    from xbetune.auto_pipeline_ui import AutomaticWindow
    from xbetune.diag_overlay_ui import OverlayWindow
    from xbetune.credits import AboutDialog
    app=W.QApplication.instance() or W.QApplication([])
    def check(parent):
        panel=parent.findChild(W.QGroupBox,"permanentCredits")
        assert panel is not None
        assert not panel.isHidden()
        assert_credits(" ".join(v.text() for v in panel.findChildren(W.QLabel)))
        assert "extensive research" in panel.findChild(W.QLabel,"credit_mulzoffh").text()
        assert parent.findChild(W.QPushButton,"aboutXBETune") is not None
    auto=AutomaticWindow(str(tmp_path/"auto.json"),resume=False,root=tmp_path/"sessions",report_dir=tmp_path/"reports")
    advanced=MainWindow(str(tmp_path/"advanced.json"))
    standalone=OverlayWindow()
    try:
        for win in (auto,advanced,standalone):
            win.show();app.processEvents();check(win)
            assert "XBETune Suite" in win.windowTitle()
            about=AboutDialog(win)
            assert "XBETune Suite" in about.windowTitle()
            panel=about.findChild(W.QGroupBox,"permanentCredits")
            assert panel is not None
            assert_credits(" ".join(v.text() for v in panel.findChildren(W.QLabel)))
            about.close();about.deleteLater()
        auto.render();check(auto)
    finally:
        for win in (auto,advanced,standalone):
            win.close();win.deleteLater()
        app.processEvents()

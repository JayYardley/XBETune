import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune.gui import MainWindow

def test_sidebar_and_workbench_pages(tmp_path):
    app=W.QApplication.instance() or W.QApplication([])
    win=MainWindow(str(tmp_path/"kb.json"))
    try:
        assert win.workspace_nav.count()==win.tabs.count()
        win.workspace_nav.setCurrentRow(win.tabs.indexOf(win.workbench))
        assert win.tabs.currentWidget() is win.workbench
        assert win.workbench.pages.count()==6
        win.tabs.setCurrentIndex(0)
        assert win.workspace_nav.currentRow()==0
    finally:
        win.close();win.deleteLater();app.processEvents()

"""720p Lab GUI smoke checks; runs on Qt-enabled GitHub runners."""
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune.gui import MainWindow
from xbetune.test_lab_ui import TestLabTab


@pytest.fixture(scope="module")
def app():
    return W.QApplication.instance() or W.QApplication([])


def test_default_home_focuses_on_lab_and_advanced_is_optional(app, tmp_path):
    w = MainWindow(str(tmp_path / "kb.json"))
    assert w.tabs.tabText(0) == "Home"
    assert w.tabs.tabText(1) == "720p Lab"
    assert w.review_btn.text().startswith("Explore 720p")
    assert not w.review_btn.isEnabled()
    assert not w.test_lab.create_btn.isEnabled()
    assert not w.patch_details.isVisible()
    w.close()


def test_lab_controls_do_not_write_without_analysis(app):
    widget = TestLabTab()
    assert not widget.create_btn.isEnabled()
    widget.target.setCurrentIndex(1)
    widget.hardware.setCurrentIndex(1)
    widget.mode.setCurrentIndex(2)
    assert not widget.create_btn.isEnabled()
    assert widget.target.currentData() == (720, 480)
    widget.close()

"""Interaction smoke tests for the beginner workflow (runs on Qt-capable CI)."""
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune.gui import MainWindow, PatchReviewDialog
from xbetune.xbe import Xbe
from xbetune.analysis import Analyzer
from .synth import build


@pytest.fixture(scope="module")
def app():
    return W.QApplication.instance() or W.QApplication([])


@pytest.fixture
def window(app, tmp_path):
    w = MainWindow(str(tmp_path / "kb.json"))
    yield w
    w.close(); w.deleteLater(); app.processEvents()


def test_home_is_guided_and_does_not_offer_patch_before_analysis(window):
    assert window.tabs.tabText(0) == "Home"
    assert window.tabs.tabText(1) == "720p Lab"
    assert window.tabs.currentWidget() is not window.test_lab
    assert window.tabs.currentWidget() is not window.patch_page
    assert not window.q_btn.isEnabled()
    assert window.guided_findings.count() == 1
    assert not window.patch_details.isVisible()


def test_preset_controls_and_memory_warning(window):
    window.easy_preset.setCurrentIndex(1)  # 720p; menu now follows cable capability
    assert window.planner.options().backbuffer == (1280, 720)
    assert "64 MB" in window.preset_warning.text()
    window.target_ram.setCurrentIndex(1)
    assert "64 MB stock" not in window.preset_warning.text()
    window.details_toggle.setChecked(True)
    window.tabs.setCurrentWidget(window.patch_page)
    assert not window.patch_details.isHidden()


def test_bad_xbe_is_handled_without_crashing(window, tmp_path, monkeypatch):
    p = tmp_path / "not-an-xbe.xbe"
    p.write_bytes(b"not a real XBE")
    called = []
    monkeypatch.setattr(W.QMessageBox, "warning", lambda *args: called.append(args))
    window.load(str(p))
    assert called and window.xbe is None


def test_cancel_preview_writes_nothing(window, tmp_path, monkeypatch):
    src = tmp_path / "demo.xbe"
    src.write_bytes(build())
    window.xbe = Xbe.load(str(src))
    window.on_done(Analyzer(window.xbe, symbols=False).run())
    window.easy_preset.setCurrentIndex(1)  # 720p; menu now follows cable capability
    out = tmp_path / "out.xbe"
    monkeypatch.setattr(W.QFileDialog, "getSaveFileName", lambda *args: (str(out), ""))
    monkeypatch.setattr(PatchReviewDialog, "exec", lambda self: W.QDialog.Rejected)
    window.quick_patch()
    assert not out.exists()
    assert src.read_bytes() == build()


def test_original_file_cannot_be_overwritten(window, tmp_path, monkeypatch):
    src = tmp_path / "demo.xbe"
    original = build(); src.write_bytes(original)
    window.xbe = Xbe.load(str(src))
    window.on_done(Analyzer(window.xbe, symbols=False).run())
    window.easy_preset.setCurrentIndex(1)  # 720p; menu now follows cable capability
    monkeypatch.setattr(W.QFileDialog, "getSaveFileName", lambda *args: (str(src), ""))
    window.quick_patch()
    assert src.read_bytes() == original
    assert "not overwrite" in window.q_msg.text().lower()

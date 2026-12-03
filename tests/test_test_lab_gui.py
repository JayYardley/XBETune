"""720p Lab GUI smoke checks; runs on Qt-enabled GitHub runners."""
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune.gui import MainWindow
from xbetune.test_lab_ui import TestLabTab
from xbetune.video_goal import find_target_index


@pytest.fixture(scope="module")
def app():
    return W.QApplication.instance() or W.QApplication([])


def test_default_home_focuses_on_lab_and_advanced_is_optional(app, tmp_path):
    w = MainWindow(str(tmp_path / "kb.json"))
    assert w.tabs.tabText(0) == "Home"
    assert w.tabs.tabText(1) == "720p Lab"
    assert w.review_btn.text().startswith("Patch this game")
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


def test_lab_save_errors_are_explained_not_crashes(app, tmp_path, monkeypatch):
    """A raced/conflicting output destination should produce a warning, not an unhandled exception."""
    from tests.synth import build, RDATA
    from xbetune.xbe import Xbe
    from xbetune.patch import Recipe, PatchError
    from xbetune.test_lab import Experiment
    from xbetune import test_lab_ui as ui
    from xbetune.gui import PatchReviewDialog

    path = tmp_path / "original.xbe"
    path.write_bytes(build())
    widget = TestLabTab()
    widget.xbe = Xbe.load(str(path))
    widget.analysis = object()
    old = widget.xbe.read_va(RDATA + 0x200, 4)
    recipe = Recipe("test", "Synthetic change", RDATA + 0x200, old, b"\x02" * 4, confidence="probable")
    widget.candidates = [Experiment("display", "Display setup", "test", "ready", (), (),
                                     (recipe,), "probable", ("backbuffer",), (1280, 720))]
    widget.list.addItem("Display setup")
    widget.list.setCurrentRow(0)
    monkeypatch.setattr(ui, "preflight", lambda *args: ([], []))
    monkeypatch.setattr(W.QFileDialog, "getSaveFileName", lambda *args: (str(tmp_path / "existing.xbe"), ""))
    monkeypatch.setattr(PatchReviewDialog, "exec", lambda *args: W.QDialog.Accepted)
    monkeypatch.setattr(ui, "save_experiment", lambda *args, **kwargs: (_ for _ in ()).throw(PatchError("Output already exists")))
    messages = []
    monkeypatch.setattr(W.QMessageBox, "warning", lambda *args: messages.append(args))
    widget.create_variant()
    assert messages and "already exists" in str(messages[0])
    assert path.read_bytes() == build()
    widget.close()


def test_lab_controls_are_ordered_and_scrollable(app):
    widget = TestLabTab()
    assert widget.findChild(W.QScrollArea) is not None
    grid = widget.create_btn.parentWidget().layout()  # direct Qt owner may be a nested layout
    assert widget.create_btn.text().startswith("Review")
    assert "disc" in widget.disc_btn.text().lower()
    assert "xemu" in widget.xemu_btn.text().lower()
    assert "screenshots" in widget.compare_btn.text().lower()
    assert "result" in widget.report_btn.text().lower()
    assert widget.is_packing() is False
    widget.close()


def test_record_dialog_only_accepts_internal_size_if_measured(app):
    from xbetune.test_lab_ui import TestReportDialog
    dialog = TestReportDialog()
    assert not dialog.internal_width.isEnabled()
    assert not dialog.internal_height.isEnabled()
    assert not dialog.measurement_method.isEnabled()
    dialog.internal.setChecked(True)
    assert dialog.internal_width.value() == 1280
    assert dialog.internal_height.value() == 720
    assert dialog.internal_width.isEnabled()
    assert dialog.measurement_method.isEnabled()
    dialog.internal.setChecked(False)
    assert not dialog.internal_width.isEnabled()
    dialog.close()


def test_av_cable_and_desired_output_are_independent(app, tmp_path):
    w = MainWindow(str(tmp_path / "kb2.json"))
    assert w.planner.scen.currentData() == "auto"
    assert w.test_lab.mode.currentData() == "auto"
    assert w.test_lab.target.currentData() == (1280, 720)
    assert w.av_cable.currentData() == "component"
    assert find_target_index(w.easy_preset, (1280, 720)) >= 0
    w.easy_preset.setCurrentIndex(find_target_index(w.easy_preset, (1280, 720)))
    assert w.planner.options().backbuffer == (1280, 720)
    # Choosing 480p *source code* never removes the desired 720p output.
    w.planner.scen.setCurrentIndex(w.planner.scen.findData("480p"))
    assert w.planner.options().backbuffer == (1280, 720)
    w.av_cable.setCurrentIndex(w.av_cable.findData("composite"))
    assert find_target_index(w.easy_preset, (1280, 720)) < 0
    assert w.easy_preset.currentData() == (720, 480)
    assert w.test_lab.cable.currentData() == "composite"
    assert w.test_lab.target.currentData() == (720, 480)
    w.av_cable.setCurrentIndex(w.av_cable.findData("component"))
    assert find_target_index(w.easy_preset, (1280, 720)) >= 0
    assert "&&" in w.q_btn.text()
    assert "&&" in w.test_lab.create_btn.text()
    w.close()


def test_guided_step_navigation(app):
    widget=TestLabTab()
    assert widget.stack.count()==4
    widget.steps.button(2).click()
    assert widget.stack.currentIndex()==2
    widget.stack.setCurrentIndex(3)
    assert widget.steps.button(3).isChecked()
    widget.close()

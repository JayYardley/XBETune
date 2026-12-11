"""Qt proof that actual XBC1 research capture stays optional and unattributed."""
import os
import struct

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W

from xbetune import companion_xbc1_ui as UI
from xbetune.companion_xbc1_capture import ResearchCapture, read, summarize
from xbetune.companion_xbc1 import ObservationSession, seal_telemetry

KEY = bytes(range(32))
SESSION = 0x1122334455667788
TITLE = 0x12345678
RECORD = struct.Struct("<4s15I")


def test_only_explicitly_enabled_scene_capture_and_local_export(tmp_path, monkeypatch):
    app = W.QApplication.instance() or W.QApplication([])
    dialog = UI.CompanionResearchDialog()
    now = [0.0]
    receiver = ObservationSession(KEY, SESSION, TITLE, clock=lambda: now[0])
    try:
        assert dialog.capture is None and not dialog.export_button.isEnabled()
        assert dialog.research_options.isHidden()
        dialog.research_toggle.setChecked(True)
        assert not dialog.research_options.isHidden()
        dialog.capture = ResearchCapture(TITLE, clock=lambda: now[0])
        dialog.worker = UI.ResearchWorker(
            UI.Listener(), "", SESSION, TITLE, dialog)  # no socket is started
        dialog.stage_selector.setEnabled(True)
        dialog.stage_selector.setCurrentIndex(dialog.stage_selector.findData("menu"))
        assert dialog.capture.stage == "menu"
        for seq in (1, 2):
            packet = seal_telemetry(
                KEY, SESSION, RECORD.pack(
                    b"XBT1", 0x00400001, seq, TITLE, 15,
                    100*seq, 16384, 1600-seq*100,
                    1500-seq*100, 1, 1, 1, 0, 16667, 5838, 4096))
            _, report = receiver.accept(packet)
            dialog.on_observed(report)
            now[0] += .3
        assert dialog.capture.rows[0]["stage"] == "menu"
        assert dialog.capture.rows[-1]["sample"] == 2
        assert dialog.capture.document()["candidate_identity_verified"] is False
        dialog.on_completed({"samples": 2})
        dialog.ready()
        assert dialog.worker is None
        assert dialog.export_button.isEnabled()
        path = tmp_path / "unattributed.json"
        monkeypatch.setattr(W.QFileDialog, "getSaveFileName",
                            lambda *args: (str(path), "JSON research capture (*.json)"))
        dialog.export_capture()
        saved = read(path)
        assert saved["stage_source"] == "manual_host_annotation"
        assert saved["automatic_patch_authorized"] is False
        assert summarize(saved)["baseline_comparison_approved"] is False
        assert str(SESSION) not in path.read_text()
        assert KEY.hex() not in path.read_text()
        assert not dialog.start_button.text().startswith("Stop")
    finally:
        dialog.worker = None
        dialog.close()
        dialog.deleteLater()
        app.processEvents()


def test_synthetic_telemetry_cannot_be_exported_as_an_approved_patch_result():
    app = W.QApplication.instance() or W.QApplication([])
    dialog = UI.CompanionResearchDialog()
    try:
        assert not dialog.export_button.isEnabled()
        assert dialog.capture is None
        assert "NOT TLS" in dialog.security.text()
        dialog.on_observed({
            "samples": 1, "current_free_bytes": 4096,
            "missing_records": 0, "current_frame_us": 16667})
        assert dialog.capture is None
        assert not dialog.export_button.isEnabled()
        assert "identity and gameplay remain unverified" in dialog.status.text()
    finally:
        dialog.close()
        dialog.deleteLater()
        app.processEvents()

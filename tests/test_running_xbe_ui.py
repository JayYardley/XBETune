"""Qt contract for optional multi-XBE inspection and ordinary manual fallback."""
import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W
from xbetune.auto_pipeline_ui import AutomaticWindow
from xbetune.running_xbe import _observation


def _session():
    return {
        "id": "c" * 32,
        "phase": "test",
        "hardware": {"environment": "original_xbox", "bios": "Cerbios debug"},
        "current": {
            "key": "multi:" + "b" * 64,
            "sha256": "b" * 64,
            "directory": "test-multi-unit",
            "deployment": {
                "patched_sha256": "b" * 64,
                "remote_path": r"F:\Games\XBETune Library\unit",
                "verification_host": "192.168.137.42",
                "files_verified": 3,
                "deployment_kind": "multi_complete",
            },
        },
    }


def test_optional_button_uses_background_readonly_worker_and_keeps_local_history(
        tmp_path, monkeypatch):
    app = W.QApplication.instance() or W.QApplication([])
    w = AutomaticWindow(resume=False, root=tmp_path/"sessions",
                        report_dir=tmp_path/"reports")
    try:
        w.folder = tmp_path
        w.session = _session()
        actions = []
        saved = []
        monkeypatch.setattr(w, "start_worker",
                            lambda action, args, cb: actions.append((action,args,cb)))
        monkeypatch.setattr(w, "render", lambda: None)
        from xbetune import auto_pipeline as P
        monkeypatch.setattr(P, "save", lambda folder, s: saved.append(folder))
        w.inspect_running_xbe()
        assert len(actions) == 1
        action, arguments, callback = actions[0]
        assert action == "inspect_multi_xbe"
        assert arguments[2] == "192.168.137.42"
        first = _observation("running_unchanged_member_disk_match",
                             "default.xbe", kind="unchanged")
        callback(first)
        assert len(saved) == 1
        assert "patched gameplay executable was not established" not in w.status.text()
        assert "does NOT show the patched gameplay XBE ran" in w.status.text()
        w.inspect_running_xbe()
        actions[-1][2](_observation("running_patched_member_disk_match",
                                   "levels/engine.xbe", kind="patched"))
        history = w.session["current"]["running_xbe_snapshots"]
        assert len(history) == 2
        assert history[-1]["changed_since_previous_check"]
        assert history[-1]["patched_member_observed"]
        assert "intervening launch was not continuously observed" in w.status.text()
        assert "remain unverified" in w.status.text()
    finally:
        w.session = None
        w.close();w.deleteLater();app.processEvents()


def test_stale_worker_result_cannot_attach_to_next_game_or_force_debug(tmp_path, monkeypatch):
    app = W.QApplication.instance() or W.QApplication([])
    w = AutomaticWindow(resume=False, root=tmp_path/"sessions",
                        report_dir=tmp_path/"reports")
    try:
        w.folder=tmp_path
        w.session=_session()
        calls=[]
        monkeypatch.setattr(w,"start_worker",
                            lambda action,args,cb:calls.append((action,args,cb)))
        from xbetune import auto_pipeline as P
        monkeypatch.setattr(P, "save",
                            lambda *args:pytest.fail("Saved stale or unapproved evidence"))
        w.inspect_running_xbe()
        w.session["current"]["sha256"]="d"*64
        calls[0][2](_observation("running_patched_member_disk_match",
                                "levels/engine.xbe",kind="patched"))
        assert "running_xbe_snapshots" not in w.session["current"]
        assert "not attached" in w.status.text()
        calls.clear()
        w.session["current"]["sha256"]="b"*64
        w.inspect_running_xbe()
        w.session["id"]="another-session"
        calls[-1][2](_observation("running_patched_member_disk_match",
                                "levels/engine.xbe",kind="patched"))
        assert "running_xbe_snapshots" not in w.session["current"]
        assert "not attached" in w.status.text()
        calls.clear()
        w.session["hardware"]["bios"]="stock"
        w.inspect_running_xbe()
        assert not calls
        w.session["hardware"]["environment"]="xemu"
        w.inspect_running_xbe()
        assert not calls
    finally:
        w.session=None
        w.close();w.deleteLater();app.processEvents()


def test_report_time_readback_for_multi_debug_keeps_manual_retail_path(
        tmp_path, monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    w=AutomaticWindow(resume=False,root=tmp_path/"sessions",
                      report_dir=tmp_path/"reports")
    try:
        w.folder=tmp_path
        w.session=_session()
        calls=[]
        monkeypatch.setattr(w,"start_worker",
                            lambda action,args,cb:calls.append((action,args,cb)))
        manual=[]
        monkeypatch.setattr(w,"record_observation",
                            lambda outcome,kwargs,identity:
                                manual.append((outcome,identity)))
        w.record("works")
        assert len(calls)==1
        assert calls[0][0]=="verify_launch"
        calls[0][2]("running_unchanged_member_disk_match")
        assert manual == [("works","running_unchanged_member_disk_match")]
        calls.clear()
        w.session["hardware"]["bios"]="stock"
        w.record("works")
        assert not calls
        assert manual[-1]==("works","not_checked")
    finally:
        w.session=None
        w.close();w.deleteLater();app.processEvents()

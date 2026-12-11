"""XBI1 Qt research view: no automatic pairing and exact test-scoped dispatch."""
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")

import pytest
pytest.importorskip("PySide6")

from PySide6 import QtWidgets as W
from xbetune.companion_boot_identity import PreparedTarget
from xbetune import companion_boot_ui as UI

TARGETS=(
    PreparedTarget("default.xbe",0x4D530001,"11"*32,role="unchanged"),
    PreparedTarget("levels/engine.xbe",0x4D530001,"22"*32,"33"*32,role="patched"),
)


def test_boot_view_does_not_open_socket_pair_or_export_inactive_capture(tmp_path):
    app=W.QApplication.instance() or W.QApplication([])
    d=UI.CompanionBoundResearchDialog(TARGETS)
    try:
        assert d.worker is None
        assert d.capture is None
        assert d.mode.currentIndex()==0
        assert d.title_id.isReadOnly()
        assert not d.research_toggle.isEnabled()
        assert not d.export_button.isEnabled()
        assert not d.stage_selector.isEnabled()
        assert "not independent" in d.security.text() or "not" in d.security.text()
        d.toggle()
        assert d.worker is None
        assert "key" in d.status.text().lower()
        keyfile=tmp_path/"unique-session.key"
        keyfile.write_bytes(bytes(range(1,33)))
        d.key_path.setText(str(keyfile))
        d.session_id.setText("1122334455667788")
        cfg,path,sid,title=d.configuration()
        assert cfg.bind_ip=="127.0.0.1"
        assert cfg.allow_private_lan is False
        assert path==str(keyfile)
        assert sid==0x1122334455667788
        assert title==TARGETS[0].title_id
        d.on_identity({"schema":"xbetune-companion-xbi1-research-v1",
                       "member_path":"levels/engine.xbe"})
        assert "Loaded code" in d.status.text()
        d.on_observed({
            "schema":"xbetune-companion-xbi1-research-v1",
            "identity_claim_matched_prepared_file":True,
            "member_path":"levels/engine.xbe","samples":3,
            "current_free_bytes":900*4096,
            "missing_records":0,"current_frame_us":17000,
        })
        assert "levels/engine.xbe" in d.status.text()
        assert "unverified" in d.status.text()
        assert "Samples: 3" in d.metrics.text()
        assert not d.export_button.isEnabled()
        video={
            "schema":"xbetune-companion-xvd1-video-v1",
            "internal_backbuffer":{"width":640,"height":480},
            "console_scanout":{"width":720,"height":480,
                               "refresh_hz":59.94,"interlaced":False},
            "anti_aliasing_samples":0,
            "reported_game_frame_fps":None,
            "reported_swap_calls_per_second":60.0,
            "aspect":{"wide_requested":True,"anamorphic_requested":True},
        }
        d.on_video({"video":video})
        shown=d.video_metrics.text()
        assert "Internal render 640×480" in shown
        assert "Console output 720×480" in shown
        assert "AA off" in shown
        assert "Game-frame FPS unknown" in shown
        assert "Swap 60/s (NOT game FPS)" in shown
        assert "External monitor unknown" in shown
        assert not d.export_button.isEnabled()
        d.show_video({"video":None})
        assert "unknown or stale" in d.video_metrics.text()
        d.on_failed("expired")
        assert "unavailable" in d.video_metrics.text()
    finally:
        d.close();d.deleteLater();app.processEvents()


def test_workflow_prepares_scope_on_worker_and_discards_wrong_test(
        tmp_path, monkeypatch):
    from xbetune.auto_pipeline_ui import AutomaticWindow
    app=W.QApplication.instance() or W.QApplication([])
    w=AutomaticWindow(resume=False,root=tmp_path/"sessions",
                      report_dir=tmp_path/"reports")
    try:
        w.folder=tmp_path
        w.session={"id":"a"*32,"phase":"test",
                   "current":{"key":"multi:"+"b"*64,"sha256":"b"*64}}
        launched=[]
        monkeypatch.setattr(w,"start_worker",
            lambda action,args,callback:launched.append((action,args,callback)))
        w.open_companion_boot_research()
        assert len(launched)==1
        assert launched[0][0]=="prepare_bound_scope"
        assert launched[0][1][0]==tmp_path
        assert launched[0][1][1]["id"]==w.session["id"]
        windows=[]
        monkeypatch.setattr(UI.CompanionBoundResearchDialog,"exec",
                            lambda dialog: windows.append(dialog.bound_targets))
        launched[0][2](TARGETS)
        assert windows==[TARGETS]
        w.session["id"]="z"*32
        launched[0][2](TARGETS)
        assert len(windows)==1
        assert "changed" in w.status.text()
        w.session["phase"]="prepare"
        w.open_companion_boot_research()
        assert len(launched)==1
    finally:
        w.session=None
        w.close();w.deleteLater();app.processEvents()



def test_entry_candidate_research_view_never_implies_live_sender(tmp_path):
    app=W.QApplication.instance() or W.QApplication([])
    candidate=PreparedTarget("nested/game.xbe",0x4D530001,"aa"*32,
                             role="entry_only")
    dialog=UI.CompanionBoundResearchDialog((candidate,))
    try:
        assert dialog.entry_candidate_mode
        assert "entry-candidate" in dialog.windowTitle()
        assert "do not contain a Companion sender" in dialog.security.text()
        assert "entry-qualified XBE" in dialog.metrics.text()
        assert not dialog.export_button.isEnabled()
        assert dialog.worker is None
    finally:
        dialog.close();dialog.deleteLater();app.processEvents()


def test_suite_research_listener_uses_entry_candidate_bundle_after_preparation(
        tmp_path,monkeypatch):
    from xbetune.auto_pipeline_ui import AutomaticWindow
    app=W.QApplication.instance() or W.QApplication([])
    w=AutomaticWindow(resume=False,root=tmp_path/"sessions",
                      report_dir=tmp_path/"reports")
    try:
        w.folder=tmp_path
        w.session={"id":"a"*32,"phase":"test",
                   "current":{"key":"multi:"+"b"*64,"sha256":"b"*64}}
        identity=("a"*32,"multi:"+"b"*64,"b"*64)
        location=tmp_path/"companion-entry-scope"
        location.mkdir()
        w._companion_entry_bundle=(identity,str(location))
        launched=[]
        monkeypatch.setattr(w,"start_worker",
            lambda action,args,callback:launched.append((action,args,callback)))
        w.open_companion_boot_research()
        assert launched[-1][0]=="prepare_bound_scope"
        assert launched[-1][1][2]==str(location)
        assert launched[-1][1][1] is not w.session
        # Returning to the unqualified source after a plan change must
        # not accidentally trust a stale marked game as the live XBE.
        w.session["current"]["key"]="plan:"+"b"*64
        w.open_companion_boot_research()
        assert launched[-1][1][2] is None
        assert len(launched)==2
    finally:
        w.session=None
        w.close();w.deleteLater();app.processEvents()

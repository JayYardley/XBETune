"""The first page configures a session; it must not claim a successful boot."""
import os
import pytest
from xbetune import auto_pipeline as P
from xbetune import process_utils
from tests.synth import build

HW={"environment":"original_xbox","ram_mb":64,"cpu_mhz":733,"encoder":"Focus","cable":"component","bios":"stock","region":"NTSC"}


def test_analysis_is_not_a_boot_observation(tmp_path):
    game=tmp_path/"game";game.mkdir()
    source=game/"original.xbe"
    source.write_bytes(build())
    folder,s=P.create(tmp_path/"sessions",source,HW)
    assert not s["prerequisites_started"]
    P.begin_analysis(folder,s,stopped=lambda:True)
    assert not P.load(folder)["prerequisites_started"]
    P.begin_analysis(folder,s)
    saved=P.load(folder)
    assert saved["phase"]=="prepare" and saved["prerequisites_started"]
    assert saved["history"][0]["evidence"]=="assumed_working" and not P.baseline_observed(saved)
    assert saved["reports"]==[] and saved["current"] is None
    assert (folder/"executable-scope.json").is_file()
    assert source.read_bytes()==build()
    assert P.confirmed_baseline(saved)


def test_analysis_rechecks_source(tmp_path):
    game=tmp_path/"game";game.mkdir()
    source=game/"original.xbe"
    source.write_bytes(build())
    folder,s=P.create(tmp_path/"sessions",source,HW)
    source.write_bytes(source.read_bytes()+b"changed")
    with pytest.raises(P.PipelineError,match="changed"):
        P.begin_analysis(folder,s)
    assert not P.load(folder)["prerequisites_started"]


def test_quiet_process_policy(monkeypatch):
    # Replace module-local os rather than the global os.name used by pathlib.
    from types import SimpleNamespace
    monkeypatch.setattr(process_utils,"os",SimpleNamespace(name="posix"))
    assert process_utils.quiet_process_kwargs()=={}
    monkeypatch.setattr(process_utils,"os",SimpleNamespace(name="nt"))
    monkeypatch.setattr(process_utils.subprocess,"CREATE_NO_WINDOW",0x08000000,raising=False)
    assert process_utils.quiet_process_kwargs()=={"creationflags":0x08000000}


def test_first_page_starts_analysis_without_a_boot_claim(tmp_path,monkeypatch):
    os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
    pytest.importorskip("PySide6")
    from PySide6 import QtWidgets as W
    from xbetune.auto_pipeline_ui import AutomaticWindow
    app=W.QApplication.instance() or W.QApplication([])
    game=tmp_path/"game";game.mkdir()
    source=game/"original.xbe"
    source.write_bytes(build())
    folder,s=P.create(tmp_path/"sessions",source,HW)
    win=AutomaticWindow(resume=False,root=tmp_path/"sessions",report_dir=tmp_path/"reports")
    try:
        win.folder=folder;win.session=s;win.render()
        buttons={b.text():b for b in win.action_host.findChildren(W.QPushButton)}
        assert "Check my game" in buttons
        assert "Game booted normally - Next step" not in buttons
        assert "Something didn’t work" not in buttons
        calls=[]
        monkeypatch.setattr(win,"start_worker",lambda *args:calls.append(args))
        buttons["Check my game"].click()
        assert calls[0][0]=="begin_analysis"
        assert P.load(folder)["reports"]==[]
        win.analysis_started(P.begin_analysis(folder,s))
        buttons={b.text() for b in win.action_host.findChildren(W.QPushButton)}
        assert "Check my game" not in buttons
        assert "Game booted normally - Next step" not in buttons
        assert "Something didn’t work" not in buttons
    finally:
        win.close()
        win.deleteLater()
        app.processEvents()

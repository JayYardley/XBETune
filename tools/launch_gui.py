"""Frozen Windows GUI entry point with a noninteractive CI startup smoke test."""
from __future__ import annotations

from multiprocessing import freeze_support
import os
import sys
import tempfile


def _self_test() -> None:
    """Ensure a packaged executable can create and close its actual Qt main window."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6 import QtWidgets as W
    app = W.QApplication.instance() or W.QApplication([])
    from xbetune.gui import MainWindow
    from xbetune.localization import LANGUAGES, load_catalog
    from xbetune.hd_catalog import load_catalog as load_hd_catalog
    # Validate frozen data assets, not just that the English GUI launches.
    for code in LANGUAGES:
        if code in ("auto", "en"):
            continue
        catalog = load_catalog(code)
        if not all(catalog.get(k) for k in ("Home", "Settings", "Graphics Test Lab")):
            raise RuntimeError(f"Missing packaged translation catalog: {code}")
    if getattr(sys,"frozen",False):
        from xbetune.symbols import verify_packaged_helper
        verify_packaged_helper()
        from xbetune.runtime_payload_bundle import BUNDLE, ENTRIES, load
        for entry in ENTRIES:
            load(BUNDLE,entry,0x20100)
    if not load_hd_catalog():
        raise RuntimeError("Missing packaged Xbox HD Patcher definitions")
    with tempfile.TemporaryDirectory(prefix="xbetune-smoke-") as tmp:
        from xbetune.auto_pipeline_ui import AutomaticWindow
        automatic=AutomaticWindow(os.path.join(tmp, "xbetune-kb.json"),resume=False,root=tmp,report_dir=tmp)
        automatic.show();app.processEvents()
        # Production ZIP smoke covers the advanced Suite/Companion entry points,
        # not just initial Qt startup. No socket, FTP or pairing is launched.
        from xbetune.companion_xbc1_ui import CompanionResearchDialog
        from xbetune.companion_xbd1_ui import CompanionDiscoveryDialog
        from xbetune.companion_xbc1_capture import ResearchCapture, summarize
        research = CompanionResearchDialog(automatic)
        discovery = CompanionDiscoveryDialog(research)
        from xbetune.companion_boot_identity import PreparedTarget
        from xbetune.companion_boot_ui import CompanionBoundResearchDialog
        bound = CompanionBoundResearchDialog((
            PreparedTarget("default.xbe",0x12345678,"11"*32),
            PreparedTarget("nested/game.xbe",0x12345678,"22"*32,"33"*32),
        ),automatic)
        if bound.worker is not None or bound.capture is not None:
            raise RuntimeError("Identity-bound research unexpectedly opened a connection")
        if bound.export_button.isEnabled() or bound.stage_selector.isEnabled():
            raise RuntimeError("Unauthenticated XBI1 export or scene labeling was enabled")
        from xbetune.companion_entry_qualification import (
            MINIMAL_WORKSPACE, COMPONENTS, SCHEMA as ENTRY_SCHEMA)
        from xbetune.companion_entry_scope import qualified_entry_targets
        from xbetune.companion_boot_identity import PreparedTarget as ENTRY_TARGET
        if not callable(qualified_entry_targets):
            raise RuntimeError("Exact candidate XBI1 scope is missing")
        if ENTRY_TARGET("default.xbe",0x12345678,"11"*32,
                        role="entry_only").role!="entry_only":
            raise RuntimeError("Entry candidate role was not preserved")
        from xbetune import xploder_adapter as ENTRY_ALLOCATOR
        from xbetune.companion_entry_media import (
            RESERVE_BYTES as ENTRY_MEDIA_RESERVE, CHUNK as ENTRY_MEDIA_CHUNK)
        from xbetune.companion_entry_xiso import (
            MAX_ISO_BYTES as ENTRY_MAX_ISO_BYTES, TOOL_NAMES as ENTRY_XISO_TOOLS)
        if (ENTRY_MEDIA_RESERVE != 64*1024*1024 or ENTRY_MEDIA_CHUNK != 1024*1024
            or ENTRY_MAX_ISO_BYTES != 16*1024*1024*1024
            or "xdvdfs.exe" not in ENTRY_XISO_TOOLS):
            raise RuntimeError("Packaged complete-game/XISO qualification support is missing")
        if (MINIMAL_WORKSPACE != 8192 or len(COMPONENTS) != 2
            or "entry-qualification-v1" not in ENTRY_SCHEMA
            or ENTRY_ALLOCATOR.shared_plan(COMPONENTS,capacity=8192)["data_bytes"] != 4096):
            raise RuntimeError("Packaged compact XBE entry qualification is missing")
        from xbetune.companion_video_link import (
            SNAPSHOT, WIRE_BYTES as VIDEO_WIRE_BYTES)
        if SNAPSHOT.size != 112 or VIDEO_WIRE_BYTES != 176:
            raise RuntimeError("Packaged native-compatible XVD1 decoder differs")
        if not hasattr(bound,"video_metrics") or (
            "unknown" not in bound.video_metrics.text().lower()):
            raise RuntimeError("XVD1 research view claimed unseen video data")
        if research.worker is not None or discovery.worker is not None:
            raise RuntimeError("Advanced Companion research unexpectedly started networking")
        if research.export_button.isEnabled():
            raise RuntimeError("Unattributed Companion export enabled without samples")
        empty = summarize(ResearchCapture(0x12345678).document())
        if empty["automatic_patch_authorized"] or empty["samples"]:
            raise RuntimeError("Unverified Companion capture was promoted")
        discovery.show();app.processEvents();discovery.close();discovery.deleteLater()
        research.show();app.processEvents();research.close();research.deleteLater()
        bound.show();app.processEvents();bound.close();bound.deleteLater()
        automatic.close();automatic.deleteLater();app.processEvents()
        window = MainWindow(os.path.join(tmp, "xbetune-kb.json"))
        app.processEvents()
        window.close()
        window.deleteLater()
        app.processEvents()


def main() -> None:
    freeze_support()
    from xbetune.app_updates import redirect
    if redirect("XBETune-Debug"):return
    if "--no-update-redirect" in sys.argv:sys.argv.remove("--no-update-redirect")
    if "--verify-tool-downloads" in sys.argv:
        from xbetune import tool_manager as tm,xemu_hdd
        import json
        from pathlib import Path
        i=sys.argv.index("--verify-tool-downloads");root=Path(sys.argv[i+1]);root.mkdir(parents=True,exist_ok=True)
        result={}
        try:
            for key in tm.TOOLS:
                p=tm.ensure(key,root=root)
                if tm.ensure(key,root=root)!=p:raise RuntimeError("Tool cache was not reused: "+key)
                result[key]=p
            result["hdd"]=xemu_hdd.ensure(root/"xemu-hdd-1.0")
            if xemu_hdd.cached(root/"xemu-hdd-1.0")!=result["hdd"]:raise RuntimeError("HDD cache was not reused")
        except Exception as exc:
            result["error"]=str(exc);raise
        finally:(root/"verification.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
        return
    if "--self-test" in sys.argv:
        _self_test()
        return
    from xbetune.gui import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()

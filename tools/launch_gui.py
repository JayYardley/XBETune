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
        automatic.show();app.processEvents();automatic.close();automatic.deleteLater();app.processEvents()
        window = MainWindow(os.path.join(tmp, "xbetune-kb.json"))
        app.processEvents()
        window.close()
        window.deleteLater()
        app.processEvents()


def main() -> None:
    freeze_support()
    if "--self-test" in sys.argv:
        _self_test()
        return
    from xbetune.gui import main as run_gui
    run_gui()


if __name__ == "__main__":
    main()

"""Render the real Qt workflow with synthetic state, without running a test.

Usage: python tools/render_workflow_previews.py --output docs/previews
Requires the normal desktop dependencies. All preferences and session logs are
isolated in a temporary directory. No game, emulator, or network is accessed.
"""
from pathlib import Path
import argparse
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    from PySide6 import QtCore as C, QtWidgets as W
    with tempfile.TemporaryDirectory(prefix="xbetune-ui-preview-") as temporary:
        root = Path(temporary)
        C.QSettings.setDefaultFormat(C.QSettings.IniFormat)
        C.QSettings.setPath(C.QSettings.IniFormat, C.QSettings.UserScope, str(root / "preferences"))
        C.QSettings("xbetune", "xbetune").setValue("language", "en")
        app = W.QApplication.instance() or W.QApplication([])
        from xbetune.auto_pipeline_ui import AutomaticWindow
        from xbetune.style import apply_style
        from xbetune.revision import DEVELOPMENT_REVISION

        def forbidden(*args, **kwargs):
            raise RuntimeError("A visual preview must not start a game or worker")

        AutomaticWindow.start_worker = forbidden
        AutomaticWindow.advance = forbidden
        for theme in ("dark", "light"):
            apply_style(app, theme == "dark")
            window = AutomaticWindow(str(root / "kb.json"), resume=False,
                root=root / "sessions", report_dir=root / "reports")
            window.resize(960, 820)
            window.show()
            for _ in range(10):app.processEvents()
            window.grab().save(str(args.output / ("workflow-home-" + theme + ".png")))
            if theme == "dark":
                folder = root / "synthetic-session"
                folder.mkdir()
                window.folder = folder
                window.session = {
                    "id": "synthetic-preview", "title": "Example game · interface preview",
                    "source_sha256": "a" * 64, "source": str(root / "original" / "default.xbe"),
                    "hardware": {"environment": "original_xbox", "ram_mb": 64, "cpu_mhz": 733,
                        "encoder": "Focus", "cable": "component", "bios": "stock", "region": "NTSC"},
                    "hardware_confirmed": True, "phase": "test", "history": [], "reports": [],
                    "development_revision": DEVELOPMENT_REVISION,
                    "current": {"directory": "test-preview", "key": "hd:synthetic", "sha256": "b" * 64,
                        "incremental": True, "game_folder": "game", "disc": "", "media_pending": False,
                        "media_note": "Synthetic interface preview; no game was patched or tested."},
                }
                window.render()
                window.resize(960, 980)
                for _ in range(10):app.processEvents()
                window.grab().save(str(args.output / "workflow-test-dark.png"))
            window.session = None
            window.close()
            window.deleteLater()
            app.processEvents()


if __name__ == "__main__":
    main()

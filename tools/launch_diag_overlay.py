import os,sys
from multiprocessing import freeze_support
def main():
    freeze_support()
    from xbetune.app_updates import redirect
    if redirect("diag-overlay-patcher"):return
    if "--no-update-redirect" in sys.argv:sys.argv.remove("--no-update-redirect")
    if "--self-test" in sys.argv:os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
    from PySide6 import QtWidgets as W
    from xbetune.diag_overlay_ui import OverlayWindow
    app=W.QApplication.instance() or W.QApplication([])
    window=OverlayWindow(resume="--self-test" not in sys.argv and len(sys.argv)!=2);window.show()
    if "--self-test" in sys.argv:
        app.processEvents()
        if window.mode()!="basic" or not window.heartbeat.isEnabled():
            raise RuntimeError("Overlay startup contract: expected Basic and available optional heartbeat")
        window.close();app.processEvents();return
    if len(sys.argv)==2:window.path.setText(sys.argv[1])
    raise SystemExit(app.exec())
if __name__=="__main__":
    if "--self-test" in sys.argv:
        # A frozen windowed executable otherwise opens a modal traceback
        # dialog on failure, masking the exception behind a CI timeout.
        try:main()
        except Exception:
            import traceback
            message=traceback.format_exc()
            if sys.stderr is not None:sys.stderr.write(message)
            log=os.environ.get("XBETUNE_SELFTEST_LOG")
            if log:
                try:
                    from pathlib import Path
                    Path(log).write_text(message,encoding="utf-8")
                except OSError:pass
            raise SystemExit(1)
    else:main()

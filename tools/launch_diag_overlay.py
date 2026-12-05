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
    window=OverlayWindow();window.show()
    if "--self-test" in sys.argv:
        app.processEvents();assert window.mode()=="none";window.close();app.processEvents();return
    if len(sys.argv)==2:window.path.setText(sys.argv[1])
    raise SystemExit(app.exec())
if __name__=="__main__":main()

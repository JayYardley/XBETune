import os,sys
from multiprocessing import freeze_support

def main():
    freeze_support()
    from xbetune.app_updates import redirect
    if redirect("xbetune-ini-editor"):return
    if "--no-update-redirect" in sys.argv:sys.argv.remove("--no-update-redirect")
    if "--self-test" in sys.argv:os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
    from PySide6 import QtWidgets as W
    from xbetune.ini_editor_ui import IniWindow
    app=W.QApplication.instance() or W.QApplication([])
    window=IniWindow();window.show()
    if "--self-test" in sys.argv:
        app.processEvents();assert not window.save_btn.isEnabled();window.close();app.processEvents();return
    if len(sys.argv)==2:window.open_path(sys.argv[1])
    raise SystemExit(app.exec())
if __name__=="__main__":main()

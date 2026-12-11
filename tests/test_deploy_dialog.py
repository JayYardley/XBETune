import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W,QtCore
from xbetune.xbox_deploy_ui import DeployDialog
from xbetune.style import stylesheet

@pytest.mark.parametrize("dark",[True,False])
@pytest.mark.parametrize("incremental,linked",[(True,False),(True,True),(False,False),(False,True)])
def test_dialog_minimum_geometry_and_single_transfer(tmp_path,monkeypatch,dark,incremental,linked):
    app=W.QApplication.instance() or W.QApplication([])
    dlg=DeployDialog(incremental=incremental,linked=linked)
    dlg.settings=QtCore.QSettings(str(tmp_path/"settings.ini"),QtCore.QSettings.IniFormat)
    dlg.setStyleSheet(stylesheet(dark))
    dlg.remember.setChecked(False)
    dlg.host.setText("192.168.1.20")
    dlg.user.setText("xbox")
    dlg.password.setText("xbox")
    dlg.drive.setText(r"F:\Games\Test")
    def no_prompt(*a,**kw):pytest.fail("Transfer asked for a redundant confirmation")
    monkeypatch.setattr(W.QMessageBox,"question",no_prompt)
    monkeypatch.setattr(W.QMessageBox,"warning",no_prompt)
    try:
        dlg.show();dlg.resize(300,160);app.processEvents()
        assert len(dlg.findChildren(W.QCheckBox))==1
        for field in dlg.fields:
            assert field.height()>=field.fontMetrics().height()+16
            assert field.height()>=36
        assert dlg.transfer_btn.text()=="Transfer"
        dlg.transfer_btn.click()
        assert dlg.result()==W.QDialog.Accepted
        assert dlg.values==("192.168.1.20","xbox","xbox",r"F:\Games\Test",True,incremental)
        assert not dlg.password.text()
    finally:
        dlg.close();dlg.deleteLater();app.processEvents()


def test_find_xbox_one_click_scans_ics_and_router_without_adapter_prompt(monkeypatch):
    from xbetune import xbox_deploy_ui as UI
    class StubWorker(QtCore.QObject):
        found=QtCore.Signal(object)
        failed=QtCore.Signal(str)
        finished=QtCore.Signal()
        def __init__(self, adapters, parent=None):
            super().__init__(parent)
            self.adapters=adapters
            self.started=False
        def start(self):self.started=True
        def requestInterruption(self):pass

    def no_prompt(*args,**kwargs):
        pytest.fail("Automatic local discovery must not ask for an adapter or extra opt-in")

    app=W.QApplication.instance() or W.QApplication([])
    monkeypatch.setattr(UI,"connected_adapters",lambda: (
        ("192.168.8.25",24),("192.168.137.1",24)))
    monkeypatch.setattr(UI,"DiscoveryWorker",StubWorker)
    monkeypatch.setattr(W.QInputDialog,"getItem",no_prompt)
    monkeypatch.setattr(W.QMessageBox,"question",no_prompt)
    dlg=UI.DeployDialog()
    try:
        dlg.find_xbox()
        assert dlg.worker.started
        assert len(dlg.worker.adapters)==2
        assert "192.168.137.0/24" in dlg.scan_status.text()
        assert "192.168.8.0/24" in dlg.scan_status.text()
        dlg.discovered(["192.168.137.25"])
        assert dlg.host.text()=="192.168.137.25"
        assert "Companion is not connected" in dlg.scan_status.text()
        dlg.discovery_ready()
        assert dlg.worker is None and dlg.scan.isEnabled()
    finally:
        dlg.close()
        dlg.deleteLater()
        app.processEvents()


def test_find_xbox_no_adapter_keeps_manual_entry(monkeypatch):
    from xbetune import xbox_deploy_ui as UI
    app=W.QApplication.instance() or W.QApplication([])
    monkeypatch.setattr(UI,"connected_adapters",lambda: ())
    dlg=UI.DeployDialog()
    try:
        dlg.host.setText("192.168.137.55")
        dlg.find_xbox()
        assert dlg.worker is None
        assert dlg.host.text()=="192.168.137.55"
        assert "manually" in dlg.scan_status.text()
    finally:
        dlg.close()
        dlg.deleteLater()
        app.processEvents()



def test_complete_multi_xbe_never_forces_replacement_or_existing_game_overwrite(
        tmp_path, monkeypatch):
    app=W.QApplication.instance() or W.QApplication([])
    dlg=DeployDialog(incremental=False, linked=True)
    dlg.settings=QtCore.QSettings(str(tmp_path/"multi.ini"),QtCore.QSettings.IniFormat)
    try:
        assert "separate test folder" in dlg.transfer_note.text()
        assert "originals are not overwritten" in dlg.transfer_note.text()
        dlg.remember.setChecked(False)
        dlg.host.setText("192.168.137.42")
        dlg.user.setText("xbox")
        dlg.password.setText("xbox")
        dlg.drive.setText(r"F:\Games")
        monkeypatch.setattr(W.QMessageBox,"warning",
                            lambda *a,**kw:pytest.fail("Valid isolated multi-XBE transfer rejected"))
        dlg.submit()
        assert dlg.result()==W.QDialog.Accepted
        assert dlg.values[-1] is False  # replace_existing=False, no destructive route
        assert dlg.values[4] is True    # explicit Transfer click approval
    finally:
        dlg.close();dlg.deleteLater();app.processEvents()

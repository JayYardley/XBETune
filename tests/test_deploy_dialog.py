import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
pytest.importorskip("PySide6")
from PySide6 import QtWidgets as W,QtCore
from xbetune.xbox_deploy_ui import DeployDialog
from xbetune.style import stylesheet

@pytest.mark.parametrize("dark",[True,False])
@pytest.mark.parametrize("incremental,linked",[(True,False),(True,True),(False,False)])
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


def test_companion_hint_does_not_grant_ftp_or_populate_transfer(tmp_path):
    from xbetune.xbox_connection_scan import LocalScan
    from xbetune.companion_discovery import CompanionLead
    from xbetune.xbox_discovery import FtpLead
    app=W.QApplication.instance() or W.QApplication([])
    dlg=DeployDialog(incremental=True)
    dlg.settings=QtCore.QSettings(str(tmp_path/"settings.ini"),QtCore.QSettings.IniFormat)
    try:
        dlg.host.clear()
        hint=CompanionLead("192.168.137.42","192.168.137.1","Ethernet",
                           "192.168.137.0/24")
        dlg.discovered(LocalScan(companion=(hint,)))
        assert not dlg.host.text()   # no silent FTP destination selection
        assert "pairing is not yet available" in dlg.discovery_note.text().lower()
        assert dlg.values is None
        ftp=FtpLead("192.168.137.42","192.168.137.1","Ethernet",
                    "192.168.137.0/24")
        dlg.discovered(LocalScan(ftp=(ftp,),companion=(hint,)))
        assert dlg.host.text()=="192.168.137.42"
        assert "not verified" in dlg.discovery_note.text()
        assert dlg.values is None   # listing is not an approved transfer
        assert dlg.transfer_btn.text()=="Transfer"
    finally:
        dlg.close();dlg.deleteLater();app.processEvents()

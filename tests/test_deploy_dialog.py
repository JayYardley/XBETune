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

"""Transient credentials and explicit deployment approval."""
from PySide6 import QtWidgets as W
from .xbox_deploy import local_address

class DeployDialog(W.QDialog):
    def __init__(self,parent=None):
        super().__init__(parent);self.values=None;self.setWindowTitle("Transfer test game to Xbox")
        v=W.QVBoxLayout(self)
        note=W.QLabel("Enable FTP in your Xbox dashboard. Use a trusted local network only: FTP is unencrypted. A new xbetune-test folder is created on the selected drive. Every file is read back and checked; existing installations are not replaced.");note.setWordWrap(True);v.addWidget(note)
        form=W.QFormLayout()
        self.host=W.QLineEdit();self.host.setPlaceholderText("192.168.1.10")
        self.user=W.QLineEdit("xbox");self.password=W.QLineEdit("xbox");self.password.setEchoMode(W.QLineEdit.Password)
        self.drive=W.QComboBox();self.drive.addItems(["E","F","G"]);self.drive.setCurrentText("F")
        for name,field in (("Xbox IPv4",self.host),("FTP username",self.user),("FTP password",self.password),("Destination drive",self.drive)):form.addRow(name,field)
        v.addLayout(form)
        self.confirm=W.QCheckBox("I own/control this Xbox, have enough free drive space, and approve uploading a separate test game.");v.addWidget(self.confirm)
        buttons=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel);v.addWidget(buttons)
        buttons.accepted.connect(self.submit);buttons.rejected.connect(self.reject)
    def submit(self):
        try:
            if not self.confirm.isChecked():raise ValueError("Confirm the destination and upload first.")
            host=local_address(self.host.text())
            if not self.user.text() or not self.password.text():raise ValueError("Enter dashboard FTP credentials.")
            self.values=(host,self.user.text(),self.password.text(),self.drive.currentText())
            self.password.clear();self.accept()
        except ValueError as e:W.QMessageBox.warning(self,"Transfer unavailable",str(e))

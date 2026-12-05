"""Transient credentials and explicit deployment approval."""
from PySide6 import QtWidgets as W,QtCore,QtNetwork
from .xbox_deploy import local_address,destination
from .xbox_discovery import scan_network,discover

class DiscoveryWorker(QtCore.QThread):
    found=QtCore.Signal(object);failed=QtCore.Signal(str)
    def __init__(self,ip,prefix,parent=None):super().__init__(parent);self.ip=ip;self.prefix=prefix
    def run(self):
        try:self.found.emit(discover(self.ip,self.prefix,stopped=self.isInterruptionRequested))
        except Exception as e:self.failed.emit(str(e))

class DeployDialog(W.QDialog):
    def __init__(self,parent=None,*,incremental=False):
        super().__init__(parent);self.incremental=incremental;self.values=None;self.worker=None;self.settings=QtCore.QSettings("xbetune","xbetune");self.setWindowTitle("Transfer test game to Xbox")
        v=W.QVBoxLayout(self)
        note=W.QLabel("Enable FTP in your Xbox dashboard. Use a trusted local network only: FTP is unencrypted. "+("Choose the existing matching game folder. Only the versioned XBE and static INI are added; the original executable is checked and never replaced. Do not modify the destination during transfer." if incremental else "A fresh test folder is created inside the selected existing destination. Files are read back and checked."));note.setWordWrap(True);v.addWidget(note)
        form=W.QFormLayout()
        self.host=W.QLineEdit();self.host.setPlaceholderText("192.168.1.10")
        self.user=W.QLineEdit("xbox");self.password=W.QLineEdit("xbox");self.password.setEchoMode(W.QLineEdit.Password)
        self.drive=W.QLineEdit();self.drive.setPlaceholderText("F:\\Games\\My Game" if incremental else "F:\\test");self.drive.setText("" if incremental else "F:\\")
        for name,field in (("Xbox IPv4",self.host),("FTP username",self.user),("FTP password",self.password),("Destination game folder" if incremental else "Destination parent folder",self.drive)):form.addRow(name,field)
        v.addLayout(form)
        self.remember=W.QCheckBox("Remember address, username and destination locally (never password)")
        self.remember.setChecked(self.settings.value("deploy_remember",False,type=bool))
        if self.remember.isChecked():
            self.host.setText(str(self.settings.value("deploy_host","")))
            self.user.setText(str(self.settings.value("deploy_user","xbox")))
            self.drive.setText(str(self.settings.value("deploy_destination", "" if incremental else self.settings.value("deploy_drive","F"))))
        v.addWidget(self.remember)
        self.scan=W.QPushButton("Find Xbox on a local network…");self.scan.clicked.connect(self.find_xbox);v.addWidget(self.scan)
        self.allow_unknown=W.QCheckBox("If automatic free-space check is unsupported, I have checked sufficient free space manually.")
        v.addWidget(self.allow_unknown)
        self.confirm=W.QCheckBox("I own/control this Xbox, have enough free space, and approve adding test files to the selected destination.");v.addWidget(self.confirm)
        self.buttons=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel);v.addWidget(self.buttons)
        self.buttons.accepted.connect(self.submit);self.buttons.rejected.connect(self.reject)
    def find_xbox(self):
        if self.worker:return
        adapters={}
        for iface in QtNetwork.QNetworkInterface.allInterfaces():
            if not iface.flags() & QtNetwork.QNetworkInterface.InterfaceFlag.IsUp:continue
            for entry in iface.addressEntries():
                ip=entry.ip().toString();prefix=entry.prefixLength()
                try:network=scan_network(ip,prefix)
                except ValueError:continue
                adapters[f"{iface.humanReadableName()} — {network}"]=(ip,prefix)
        if not adapters:W.QMessageBox.information(self,"Discovery","No supported local IPv4 adapter. Enter Xbox IP manually.");return
        choice,ok=W.QInputDialog.getItem(self,"Local network","Choose your own network to check for Xbox FTP greetings:",list(adapters),0,False)
        if not ok:return
        ip,prefix=adapters[choice]
        if W.QMessageBox.question(self,"Confirm discovery","Check FTP greetings on "+str(scan_network(ip,prefix))+"? No logins or commands will be attempted.")!=W.QMessageBox.Yes:return
        self.scan.setEnabled(False);self.buttons.setEnabled(False)
        self.worker=DiscoveryWorker(ip,prefix,self)
        self.worker.found.connect(self.discovered);self.worker.failed.connect(self.discovery_error);self.worker.finished.connect(self.discovery_ready);self.worker.start()
        self.scan.setText("Looking for Xbox FTP greetings…")
    @QtCore.Slot(object)
    def discovered(self,results):
        if not results:W.QMessageBox.information(self,"Discovery","No recognizable Xbox greeting. Enter the IP shown by your dashboard manually.");return
        chosen,ok=W.QInputDialog.getItem(self,"Possible Xbox consoles","Confirm the correct address against your Xbox dashboard:",results,0,False)
        if ok:self.host.setText(chosen)
    @QtCore.Slot(str)
    def discovery_error(self,message):W.QMessageBox.warning(self,"Discovery unavailable",message)
    @QtCore.Slot()
    def discovery_ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.buttons.setEnabled(True);self.scan.setEnabled(True);self.scan.setText("Find Xbox on a local network…")
    def reject(self):
        if self.worker:self.worker.requestInterruption();return
        super().reject()
    def closeEvent(self,event):
        if self.worker:self.worker.requestInterruption();event.ignore()
        else:super().closeEvent(event)
    def submit(self):
        try:
            if not self.confirm.isChecked():raise ValueError("Confirm the destination and upload first.")
            host=local_address(self.host.text());drive,parts=destination(self.drive.text())
            if self.incremental and not parts:raise ValueError("Enter the existing game folder, not just a drive.")
            if not self.user.text() or not self.password.text():raise ValueError("Enter dashboard FTP credentials.")
            self.settings.setValue("deploy_remember",self.remember.isChecked())
            for key,value in (("deploy_host",host),("deploy_user",self.user.text()),("deploy_destination",self.drive.text().strip())):
                if self.remember.isChecked():self.settings.setValue(key,value)
                else:self.settings.remove(key)
            self.values=(host,self.user.text(),self.password.text(),self.drive.text().strip(),self.allow_unknown.isChecked())
            self.password.clear();self.accept()
        except ValueError as e:W.QMessageBox.warning(self,"Transfer unavailable",str(e))

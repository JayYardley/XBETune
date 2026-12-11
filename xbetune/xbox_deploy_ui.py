"""Simple one-action FTP deployment; backups and verification remain mandatory."""
from PySide6 import QtWidgets as W,QtCore,QtNetwork
from .xbox_deploy import local_address,destination
from .xbox_discovery import local_adapters
from .xbox_connection_scan import find_local,summary

class DiscoveryWorker(QtCore.QThread):
    found=QtCore.Signal(object);failed=QtCore.Signal(str)
    def __init__(self,adapters,parent=None):super().__init__(parent);self.adapters=tuple(adapters)
    def run(self):
        try:self.found.emit(find_local(self.adapters,stopped=self.isInterruptionRequested))
        except Exception as e:self.failed.emit(str(e))

class DeployDialog(W.QDialog):
    def __init__(self,parent=None,*,incremental=False,linked=False):
        super().__init__(parent);self.incremental=incremental;self.linked=linked;self.values=None;self.worker=None;self.settings=QtCore.QSettings("xbetune","xbetune");self.setWindowTitle("Transfer test game to Xbox")
        v=W.QVBoxLayout(self);v.setContentsMargins(16,16,16,16);v.setSpacing(12)
        self.setMinimumWidth(480);self.resize(640,440)
        note=W.QLabel("Enable FTP in your Xbox dashboard. Use a trusted local network only; FTP is unencrypted.");note.setWordWrap(True);v.addWidget(note)
        form=W.QFormLayout();form.setSpacing(8)
        form.setFieldGrowthPolicy(W.QFormLayout.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(W.QFormLayout.WrapLongRows)
        self.host=W.QLineEdit();self.host.setPlaceholderText("192.168.1.10")
        self.user=W.QLineEdit("xbox");self.password=W.QLineEdit("xbox");self.password.setEchoMode(W.QLineEdit.Password)
        self.drive=W.QLineEdit();self.drive.setPlaceholderText("F:\\Games\\My Game" if incremental else "F:\\test");self.drive.setText("" if incremental else "F:\\")
        self.fields=(self.host,self.user,self.password,self.drive)
        for name,field in (("Xbox IPv4",self.host),("FTP username",self.user),("FTP password",self.password),("Destination game folder" if incremental else "Destination parent folder",self.drive)):
            # The application stylesheet adds 7px padding on both sides.
            # Prevent Qt from squeezing a line edit to its bare font height.
            field.setMinimumHeight(max(36,field.sizeHint().height(),field.fontMetrics().height()+20))
            field.setSizePolicy(W.QSizePolicy.Expanding,W.QSizePolicy.Fixed)
            form.addRow(name,field)
        v.addLayout(form)
        self.remember=W.QCheckBox("Remember address, username and destination locally (never password)")
        self.remember.setChecked(self.settings.value("deploy_remember",False,type=bool))
        if self.remember.isChecked():
            self.host.setText(str(self.settings.value("deploy_host","")))
            self.user.setText(str(self.settings.value("deploy_user","xbox")))
            self.drive.setText(str(self.settings.value("deploy_destination", "" if incremental else self.settings.value("deploy_drive","F"))))
        v.addWidget(self.remember)
        tools=W.QHBoxLayout()
        self.browse=W.QPushButton("Browse Xbox folders…");self.browse.clicked.connect(self.browse_folders);tools.addWidget(self.browse)
        self.scan=W.QPushButton("Find Xbox…");self.scan.clicked.connect(self.find_xbox);tools.addWidget(self.scan);v.addLayout(tools)
        self.discovery_note=W.QLabel("Find Xbox checks local dashboard FTP and Companion hints. Neither search signs in.")
        self.discovery_note.setWordWrap(True);v.addWidget(self.discovery_note)
        # Clicking Transfer is the explicit approval; no repetitive opt-ins.
        # Replacement is the normal changed-file path, never a full-game overwrite.
        message=("Close the game first. XBETune backs up and replaces the matching XBEs and INI, verifies the transfer and attempts rollback if it fails." if incremental else "XBETune creates a separate test folder and verifies the transferred files.")
        self.transfer_note=W.QLabel(message+" Free space is checked when supported; otherwise ensure there is enough space. Transfer only to an Xbox you control.")
        self.transfer_note.setWordWrap(True);v.addWidget(self.transfer_note)
        v.addStretch()
        self.buttons=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel);v.addWidget(self.buttons)
        self.transfer_btn=self.buttons.button(W.QDialogButtonBox.Ok);self.transfer_btn.setText("Transfer");self.transfer_btn.setObjectName("primaryButton")
        self.transfer_btn.setDefault(False);self.transfer_btn.setAutoDefault(False)
        # Enforce a layout-derived minimum even after the global stylesheet
        # is applied; the dialog is resizable but cannot compress its inputs.
        self.ensurePolished();v.activate();self.setMinimumHeight(v.minimumSize().height())
        self.buttons.accepted.connect(self.submit);self.buttons.rejected.connect(self.reject)
    def browse_folders(self):
        if self.worker:return
        from .remote_folder_ui import FolderDialog
        try:host=local_address(self.host.text())
        except ValueError as exc:W.QMessageBox.warning(self,"Xbox address",str(exc));return
        d=FolderDialog(host,self.user.text(),self.password.text(),self.drive.text(),self)
        if d.exec() and d.selected:self.drive.setText(d.selected)
    def find_xbox(self):
        if self.worker:return
        entries=[]
        for iface in QtNetwork.QNetworkInterface.allInterfaces():
            flags=iface.flags()
            if not flags & QtNetwork.QNetworkInterface.InterfaceFlag.IsUp:continue
            for entry in iface.addressEntries():
                entries.append((iface.humanReadableName(),entry.ip().toString(),entry.prefixLength()))
        try:adapters=local_adapters(entries)
        except ValueError as exc:W.QMessageBox.warning(self,"Discovery unavailable",str(exc));return
        if not adapters:
            W.QMessageBox.information(self,"Find Xbox",
                "No usable local IPv4 interface. Check the Xbox cable or enter its IP manually.")
            return
        self.scan.setEnabled(False);self.buttons.setEnabled(False)
        self.worker=DiscoveryWorker(adapters,self)
        self.worker.found.connect(self.discovered)
        self.worker.failed.connect(self.discovery_error)
        self.worker.finished.connect(self.discovery_ready)
        self.discovery_note.setText(f"Checking {len(adapters)} local network(s) for dashboard FTP and Companion. No passwords or logins are sent.")
        self.scan.setText("Finding Xbox on local networks…")
        self.worker.start()
    @QtCore.Slot(object)
    def discovered(self,results):
        # A Companion hint never populates FTP credentials or authorizes a
        # transfer. Do not silently merge two services by coincident IP.
        self.discovery_note.setText(summary(results))
        self.discovery_note.setToolTip("\n".join(results.failed_checks))
        ftps=results.ftp
        if not ftps:return
        if len(ftps)==1:
            lead=ftps[0]
        else:
            choices=[f"{x.host} via {x.interface} ({x.source_address})" for x in ftps]
            selected,ok=W.QInputDialog.getItem(
                self,"Possible Xbox dashboards",
                "Choose the Xbox to transfer to and verify its IP on the dashboard:",
                choices,0,False)
            if not ok:return
            lead=ftps[choices.index(selected)]
        self.host.setText(lead.host)
        # Same-address overlap remains a *hint*, not a single trusted identity.
        overlap=any(x.host==lead.host and x.source_address==lead.source_address
                    for x in results.companion)
        note=(f"Possible dashboard FTP at {lead.host} via {lead.interface} "
              f"({lead.source_address}). Confirm the IP on the Xbox.")
        if overlap:
            note+=" Companion also replied on this route, but pairing and identity are not verified."
        else:
            note+=" FTP banners are not authenticated identity."
        self.discovery_note.setText(note)
    @QtCore.Slot(str)
    def discovery_error(self,message):W.QMessageBox.warning(self,"Discovery unavailable",message)
    @QtCore.Slot()
    def discovery_ready(self):
        w=self.worker;self.worker=None;w.deleteLater();self.buttons.setEnabled(True);self.scan.setEnabled(True);self.scan.setText("Find Xbox…")
    def reject(self):
        if self.worker:self.worker.requestInterruption();return
        super().reject()
    def closeEvent(self,event):
        if self.worker:self.worker.requestInterruption();event.ignore()
        else:super().closeEvent(event)
    def submit(self):
        try:
            host=local_address(self.host.text());drive,parts=destination(self.drive.text())
            if self.incremental and not parts:raise ValueError("Enter the existing game folder, not just a drive.")
            if self.linked and not self.incremental:raise ValueError("Linked executable replacement requires a changed-file test.")
            if not self.user.text() or not self.password.text():raise ValueError("Enter dashboard FTP credentials.")
            self.settings.setValue("deploy_remember",self.remember.isChecked())
            for key,value in (("deploy_host",host),("deploy_user",self.user.text()),("deploy_destination",self.drive.text().strip())):
                if self.remember.isChecked():self.settings.setValue(key,value)
                else:self.settings.remove(key)
            self.values=(host,self.user.text(),self.password.text(),self.drive.text().strip(),True,bool(self.incremental))
            self.password.clear();self.accept()
        except ValueError as e:W.QMessageBox.warning(self,"Transfer unavailable",str(e))
